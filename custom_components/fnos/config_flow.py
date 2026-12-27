"""飞牛 fnOS 集成配置流程。"""
from __future__ import annotations

import logging
import re

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.const import CONF_HOST, CONF_PASSWORD, CONF_PORT, CONF_USERNAME
from homeassistant.core import EVENT_HOMEASSISTANT_STOP, callback
from homeassistant.data_entry_flow import FlowResult

from .api import (
    ERR_BAD_CREDENTIAL,
    FnOsApiError,
    FnOsClient,
    FnOsTwoFactorFailed,
    FnOsTwoFactorRequired,
)
from .const import (
    CONF_UPDATE_INTERVAL,
    CONF_WEB_BASE_URL,
    CONF_SSL,
    CONF_VERIFY_SSL,
    DEFAULT_PORT,
    DEFAULT_UPDATE_INTERVAL,
    DOMAIN,
    MAX_UPDATE_INTERVAL,
    MIN_UPDATE_INTERVAL,
)

_LOGGER = logging.getLogger(__name__)

STEP_USER_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_HOST): str,
        vol.Required(CONF_PORT, default=DEFAULT_PORT): int,
        vol.Required(CONF_SSL, default=False): bool,
        vol.Optional(CONF_VERIFY_SSL, default=True): bool,
        vol.Required(CONF_USERNAME, default="admin"): str,
        vol.Required(CONF_PASSWORD): str,
    }
)

STEP_TWOFA_SCHEMA = vol.Schema(
    {
        vol.Required("code"): str,
        vol.Optional("restart", default=False): bool,
    }
)

OPTIONS_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_UPDATE_INTERVAL, default=DEFAULT_UPDATE_INTERVAL):
            vol.All(vol.Coerce(int), vol.Range(min=MIN_UPDATE_INTERVAL,
                                               max=MAX_UPDATE_INTERVAL)),
        vol.Optional(CONF_WEB_BASE_URL, default=""): str,
    }
)


def _validate_client(client):
    """登录 + 拉一轮快照验证配置；client 的关闭由调用方负责。"""
    client.must("appcgi.sysinfo.getHostName")
    return True


def _entry_data(client, user_input):
    """构造 entry.data：保留原配置字段并附加已授权会话材料。"""
    data = dict(user_input)
    data.update(client.auth_data())
    return data


class FnOsConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """处理配置、重新配置与重新认证流程（均兼容两步验证）。"""

    VERSION = 1

    def __init__(self):
        super().__init__()
        # 2FA 挑战后需要保持同一个 WS 会话，供下一步 submit_twofa 继续。
        self._pending_client = None
        self._pending_input = None
        # "create" / "reauth" / "reconfigure"：决定 2FA 完成后如何落地会话材料。
        self._pending_mode = "create"
        self._stop_unsub = None

    @callback
    def _on_stop(self, _event):
        """HA 停机时释放尚未完成的 2FA WS 会话。"""
        if self._pending_client is not None:
            try:
                self.hass.async_create_task(self._async_close_pending())
            except RuntimeError:  # 事件循环已关闭
                pass

    async def _async_close_pending(self):
        """关闭并清理 2FA 暂存会话。"""
        client, self._pending_client = self._pending_client, None
        self._pending_input = None
        self._pending_mode = "create"
        if self._stop_unsub is not None:
            self._stop_unsub()
            self._stop_unsub = None
        if client is not None:
            await self.hass.async_add_executor_job(client.close)

    async def _async_stash_client(self, client, user_input, mode):
        """暂挂半开 WS，等待用户在两步验证步骤提交验证码。"""
        self._pending_client = client
        self._pending_input = dict(user_input)
        self._pending_mode = mode
        if self._stop_unsub is None:
            self._stop_unsub = self.hass.bus.async_listen_once(
                EVENT_HOMEASSISTANT_STOP, self._on_stop
            )

    def _async_finish(self, client, user_input, mode):
        """按流程来源落地已授权会话材料。"""
        data = _entry_data(client, user_input)
        if mode == "reauth":
            return self.async_update_reload_and_abort(
                self._get_reauth_entry(), data_updates=data
            )
        if mode == "reconfigure":
            return self.async_update_reload_and_abort(
                self._get_reconfigure_entry(), data_updates=data
            )
        return self.async_create_entry(
            title=f"飞牛 fnOS · {user_input[CONF_HOST]}",
            data=data,
        )

    async def _async_validate_input(self, user_input, step_id, mode,
                                    *, unique_id=False):
        """统一登录校验 + 2FA 分流。返回 (errors, result)。"""
        await self._async_close_pending()
        if unique_id:
            await self.async_set_unique_id(
                f"{user_input[CONF_HOST]}:{user_input[CONF_PORT]}")
            self._abort_if_unique_id_configured()
        client = FnOsClient(
            host=user_input[CONF_HOST], port=user_input[CONF_PORT],
            username=user_input[CONF_USERNAME],
            password=user_input[CONF_PASSWORD],
            ssl=user_input.get(CONF_SSL, False),
            verify_ssl=user_input.get(CONF_VERIFY_SSL, True),
        )
        try:
            await self.hass.async_add_executor_job(
                _validate_client, client
            )
        except FnOsTwoFactorRequired as err:
            if err.setup_required:
                await self.hass.async_add_executor_job(client.close)
                return {"base": "twofa_setup_required"}, None
            # 保持 WS 半开和 pending 上下文，转到验证码步骤。
            await self._async_stash_client(client, user_input, mode)
            return {}, await self.async_step_twofa()
        except FnOsApiError as err:
            await self.hass.async_add_executor_job(client.close)
            if err.errno == ERR_BAD_CREDENTIAL:
                return {"base": "invalid_auth"}, None
            return {"base": "cannot_connect"}, None
        except Exception:  # pylint: disable=broad-except
            _LOGGER.exception("fnOS 连接校验失败")
            await self.hass.async_add_executor_job(client.close)
            return {"base": "cannot_connect"}, None
        result = self._async_finish(client, user_input, mode)
        await self.hass.async_add_executor_job(client.close)
        return {}, result

    def _schema_for(self, step_id):
        """按流程来源构造主机/账号表单（reauth 沿用已配置主机与用户名）。"""
        if step_id == "reauth":
            entry = self._get_reauth_entry()
            return vol.Schema(
                {
                    vol.Required(CONF_PASSWORD): str,
                    vol.Optional(
                        CONF_SSL,
                        default=entry.data.get(CONF_SSL, False),
                    ): bool,
                }
            )
        if step_id == "reconfigure":
            entry = self._get_reconfigure_entry()
            return vol.Schema(
                {
                    vol.Required(
                        CONF_HOST,
                        default=entry.data.get(CONF_HOST),
                    ): str,
                    vol.Required(
                        CONF_PORT,
                        default=entry.data.get(CONF_PORT, DEFAULT_PORT),
                    ): int,
                    vol.Required(
                        CONF_SSL,
                        default=entry.data.get(CONF_SSL, False),
                    ): bool,
                    vol.Optional(
                        CONF_VERIFY_SSL,
                        default=entry.data.get(CONF_VERIFY_SSL, True),
                    ): bool,
                    vol.Required(
                        CONF_USERNAME,
                        default=entry.data.get(CONF_USERNAME, "admin"),
                    ): str,
                    vol.Required(CONF_PASSWORD): str,
                }
            )
        return STEP_USER_SCHEMA

    async def async_step_user(self, user_input=None):
        errors = {}
        if user_input is not None:
            errors, result = await self._async_validate_input(
                user_input, "user", "create", unique_id=True
            )
            if result is not None:
                return result
        return self.async_show_form(
            step_id="user", data_schema=STEP_USER_SCHEMA, errors=errors
        )

    async def async_step_reconfigure(self, user_input=None):
        """修改主机/账号/密码，重新登录并刷新已授权会话材料。"""
        errors = {}
        if user_input is not None:
            errors, result = await self._async_validate_input(
                user_input, "reconfigure", "reconfigure"
            )
            if result is not None:
                return result
        return self.async_show_form(
            step_id="reconfigure",
            data_schema=self._schema_for("reconfigure"),
            errors=errors,
        )

    async def async_step_reauth(self, entry_data):
        """运行期会话/2FA 失效时由协调器触发，重新验证凭据。"""
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(self, user_input=None):
        errors = {}
        if user_input is not None:
            entry = self._get_reauth_entry()
            payload = {
                CONF_HOST: entry.data[CONF_HOST],
                CONF_PORT: entry.data.get(CONF_PORT, DEFAULT_PORT),
                CONF_SSL: user_input.get(
                    CONF_SSL, entry.data.get(CONF_SSL, False)),
                CONF_VERIFY_SSL: entry.data.get(CONF_VERIFY_SSL, True),
                CONF_USERNAME: entry.data.get(CONF_USERNAME, "admin"),
                CONF_PASSWORD: user_input[CONF_PASSWORD],
            }
            errors, result = await self._async_validate_input(
                payload, "reauth_confirm", "reauth"
            )
            if result is not None:
                return result
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=self._schema_for("reauth"),
            errors=errors,
        )

    async def async_step_twofa(self, user_input=None):
        """输入身份验证器中的 6 位验证码，完成两步验证登录。"""
        errors = {}
        if self._pending_client is None or self._pending_input is None:
            return await self.async_step_user()
        pending_input = dict(self._pending_input)
        mode = self._pending_mode
        if user_input is not None:
            if user_input.get("restart"):
                await self._async_close_pending()
                if mode == "reauth":
                    return await self.async_step_reauth_confirm()
                if mode == "reconfigure":
                    return await self.async_step_reconfigure()
                return await self.async_step_user()
            code = str(user_input.get("code", "")).strip()
            if not re.fullmatch(r"\d{6}", code):
                errors["base"] = "invalid_twofa_code"
            else:
                try:
                    await self.hass.async_add_executor_job(
                        self._pending_client.submit_twofa, code
                    )
                except FnOsTwoFactorFailed as err:
                    _LOGGER.debug(
                        "fnOS 两步验证未通过：errno=%s", err.errno
                    )
                    if err.errno == 8192:
                        errors["base"] = "twofa_protocol_error"
                    else:
                        errors["base"] = "invalid_twofa_code"
                except FnOsApiError as err:
                    _LOGGER.warning(
                        "fnOS 两步验证请求失败：errno=%s（%s）",
                        err.errno, err,
                    )
                    errors["base"] = "cannot_connect"
                except Exception:  # pylint: disable=broad-except
                    _LOGGER.exception("fnOS 两步验证失败")
                    errors["base"] = "cannot_connect"
                else:
                    result = self._async_finish(
                        self._pending_client, pending_input, mode
                    )
                    await self._async_close_pending()
                    return result
        return self.async_show_form(
            step_id="twofa", data_schema=STEP_TWOFA_SCHEMA, errors=errors
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return FnOsOptionsFlow()


class FnOsOptionsFlow(config_entries.OptionsFlow):
    """选项：数据刷新间隔 / 显式访问基地址。"""

    async def async_step_init(self, user_input=None):
        if user_input is not None:
            return self.async_create_entry(title="", data=user_input)
        schema = vol.Schema(
            {
                vol.Required(
                    CONF_UPDATE_INTERVAL,
                    default=self.config_entry.options.get(
                        CONF_UPDATE_INTERVAL, DEFAULT_UPDATE_INTERVAL),
                ): vol.All(vol.Coerce(int),
                           vol.Range(min=MIN_UPDATE_INTERVAL,
                                     max=MAX_UPDATE_INTERVAL)),
                vol.Optional(
                    CONF_WEB_BASE_URL,
                    default=self.config_entry.options.get(
                        CONF_WEB_BASE_URL, ""),
                ): str,
            }
        )
        return self.async_show_form(step_id="init", data_schema=schema)
