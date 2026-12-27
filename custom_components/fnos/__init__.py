"""飞牛 fnOS 集成入口。"""
from __future__ import annotations

import logging
import time
from datetime import timedelta

from homeassistant.config_entries import SOURCE_REAUTH, ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import ConfigEntryNotReady
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.update_coordinator import (
    CoordinatorEntity,
    DataUpdateCoordinator,
    UpdateFailed,
)

from .api import (
    DATA_AUTH_TOKEN,
    DATA_DECRYPTED_SECRET,
    DATA_DEVICE_ID,
    DATA_LONG_TOKEN,
    FnOsApiError,
    FnOsClient,
    FnOsTwoFactorRequired,
)
from .const import (
    CONF_UPDATE_INTERVAL,
    CONF_VERIFY_SSL,
    CONF_WEB_BASE_URL,
    DATA_KEY,
    DEFAULT_UPDATE_INTERVAL,
    DOMAIN,
    KIND_DOCKER,
    KIND_FILE,
    KIND_HOST,
    KIND_PHOTO,
    KIND_VM,
    KIND_VIDEO,
    MAX_UPDATE_INTERVAL,
    MIN_UPDATE_INTERVAL,
    PLATFORMS,
)
from . import origin as origin_mod
from . import web_proxy
from .naming import ForcedEntityIdMixin, device_token, entry_token

_LOGGER = logging.getLogger(__name__)


def entry_slug(entry: ConfigEntry) -> str:
    return entry.entry_id


def device_identifier(entry: ConfigEntry, kind: str, key: str = "") -> str:
    """设备 identifier：``<entry_id>:<kind>[:<key>]``（与 origin.py 约定一致）。"""
    return f"{entry.entry_id}:{kind}:{key}" if key else f"{entry.entry_id}:{kind}"


def _interval_seconds(options: dict) -> int:
    try:
        value = int(options.get(CONF_UPDATE_INTERVAL, DEFAULT_UPDATE_INTERVAL))
    except (TypeError, ValueError):
        value = DEFAULT_UPDATE_INTERVAL
    return max(MIN_UPDATE_INTERVAL, min(MAX_UPDATE_INTERVAL, value))


class FnOsCoordinator(DataUpdateCoordinator):
    """中央数据协调器：executor 里跑同步 WS 客户端拉全量快照。"""

    def __init__(self, hass, entry, client: FnOsClient):
        self.entry = entry
        self.client = client
        # 已应用的 options 快照：用于区分 options 变更与 token 轮换的 data 写回。
        self.applied_options = dict(entry.options)
        super().__init__(
            hass,
            _LOGGER,
            name=f"{DOMAIN}_{entry.entry_id}",
            update_interval=timedelta(
                seconds=_interval_seconds(entry.options)),
        )

    async def _async_update_data(self):
        try:
            snapshot = await self.hass.async_add_executor_job(
                self.client.fetch_all
            )
        except FnOsTwoFactorRequired as err:
            # 运行期 token 失效回退密码登录时若再次触发 2FA，主动引导重认证，
            # 否则条目只会一直 ConfigEntryNotReady，用户只能删掉重配。
            self._start_reauth()
            raise UpdateFailed("fnOS 需要重新完成两步验证") from err
        except FnOsApiError as err:
            raise UpdateFailed(str(err)) from err
        except Exception as err:  # pylint: disable=broad-except
            raise UpdateFailed(f"fnOS 数据拉取失败：{err}") from err
        self._persist_auth()
        return snapshot

    @callback
    def _start_reauth(self):
        """发起 reauth 流程（同一条目只发起一次，避免刷屏）。"""
        for flow in self.hass.config_entries.flow.async_progress_by_handler(
                DOMAIN):
            ctx = flow.get("context") or {}
            if (ctx.get("source") == SOURCE_REAUTH
                    and ctx.get("entry_id") == self.entry.entry_id):
                return
        self.hass.async_create_task(
            self.hass.config_entries.flow.async_init(
                DOMAIN,
                context={
                    "source": SOURCE_REAUTH,
                    "entry_id": self.entry.entry_id,
                },
                data=dict(self.entry.data),
            )
        )

    def _persist_auth(self):
        """会话刷新后（如 tokenLogin 轮换 token）把材料写回 entry.data。"""
        auth_data = self.client.auth_data()
        if not auth_data:
            return
        data = {**self.entry.data, **auth_data}
        if data != self.entry.data:
            self.hass.config_entries.async_update_entry(
                self.entry, data=data
            )


#: 设备集合没变时的兜底重扫间隔（秒）：不必每 30 秒全表 upsert + 修剪
_DEVICE_RESCAN_SECONDS = 600.0


def _device_signature(snap):
    """设备集合签名：主机名/版本 + 容器名 + 虚拟机名。"""
    host = snap.get("host") or {}
    # 带上镜像/标题：镜像升级或虚拟机改名时设备注册表也能及时同步
    containers = tuple(sorted(
        (str(row.get("name")), str(row.get("image") or ""))
        for row in (snap.get("docker") or {}).get("containers") or []
        if isinstance(row, dict) and row.get("name")))
    vms = tuple(sorted(
        (str(vm.get("name")), str(vm.get("title") or ""))
        for vm in (snap.get("vms") or {}).get("list") or []
        if isinstance(vm, dict) and vm.get("name")))
    return (host.get("hostname"), host.get("version"),
            containers, vms)


def sync_devices_if_needed(hass, entry, snap):
    """设备集合没变就跳过 upsert/修剪，只在变化或每 10 分钟兜底时执行。"""
    info = (hass.data.get(DOMAIN) or {}).get(entry.entry_id)
    if info is None:
        snapshot_devices(hass, entry, snap)
        return
    signature = _device_signature(snap)
    now = time.monotonic()
    if (info.get("_dev_sig") == signature
            and now - info.get("_dev_sig_at", 0.0) < _DEVICE_RESCAN_SECONDS):
        return
    info["_dev_sig"] = signature
    info["_dev_sig_at"] = now
    snapshot_devices(hass, entry, snap)


def snapshot_devices(hass, entry, snap):
    """按快照增补设备注册表（幂等 upsert；容器/虚拟机增删自动跟随）。"""
    dev_reg = dr.async_get(hass)
    hostname = (snap.get("host") or {}).get("hostname") or entry.data.get("host")
    version = (snap.get("host") or {}).get("version") or ""

    def upsert(identifier, name, model):
        dev_reg.async_get_or_create(
            config_entry_id=entry.entry_id,
            identifiers={(DOMAIN, identifier)},
            name=name,
            manufacturer="飞牛",
            model=model or "fnOS",
        )

    upsert(device_identifier(entry, KIND_HOST),
           f"飞牛主机 · {hostname}", f"fnOS {version}".strip())
    upsert(device_identifier(entry, KIND_FILE), "飞牛文件", "文件管理")
    upsert(device_identifier(entry, KIND_PHOTO), "飞牛相册", "相册")
    upsert(device_identifier(entry, KIND_VIDEO), "飞牛影视", "影视")

    live_dynamic = set()
    for container in (snap.get("docker") or {}).get("containers") or []:
        name = container.get("name")
        if name:
            ident = device_identifier(entry, KIND_DOCKER, name)
            live_dynamic.add(ident)
            upsert(ident, f"Docker · {name}",
                   container.get("image") or "Docker 容器")
    for vm in (snap.get("vms") or {}).get("list") or []:
        # key 用 name：domain 系列接口（/domain/start 等）与 noVNC 页
        # /vm/vnc/<name> 均以 name 为唯一标识（uuid 拿不到）
        vm_name = str(vm.get("name") or "")
        if vm_name:
            ident = device_identifier(entry, KIND_VM, vm_name)
            live_dynamic.add(ident)
            upsert(ident, f"虚拟机 · {vm.get('title') or vm_name}", "fnOS 虚拟机")

    _prune_devices(hass, entry, live_dynamic)


def _prune_devices(hass, entry, live_dynamic):
    """清掉历史遗留/幽灵设备：旧「设置」设备、实体挂错产生的无名设备、
    已删除容器/VM 的残留设备。每轮刷新调用（幂等，无变化零开销）。"""
    dev_reg = dr.async_get(hass)
    ent_reg = er.async_get(hass)
    valid_static = {
        device_identifier(entry, kind)
        for kind in (KIND_HOST, KIND_FILE, KIND_PHOTO, KIND_VIDEO)
    }
    for device in dr.async_entries_for_config_entry(dev_reg, entry.entry_id):
        identifier = next(
            (ident[1] for ident in device.identifiers if ident[0] == DOMAIN),
            None)
        if identifier is None:
            continue
        if identifier in valid_static or identifier in live_dynamic:
            continue
        # 还有实体挂在该设备上就不删（等下一轮实体迁移完后再清）
        if not er.async_entries_for_device(ent_reg, device.id):
            _LOGGER.info("fnOS 清理无效设备：%s", identifier)
            dev_reg.async_remove_device(device.id)


def live_dynamic_keys(snap):
    """快照里当前存在的动态设备：``{(kind, key)}``（容器 / 虚拟机）。"""
    snap = snap or {}
    keys: set = set()
    for row in (snap.get("docker") or {}).get("containers") or []:
        name = row.get("name")
        if name:
            keys.add((KIND_DOCKER, str(name)))
    for vm in (snap.get("vms") or {}).get("list") or []:
        name = str(vm.get("name") or "")
        if name:
            keys.add((KIND_VM, name))
    return keys


def remove_entities_by_unique_id(hass, domain, unique_ids):
    """按 unique_id 删除实体（注册表条目删除后实体自己会退出状态机）。

    不用 ``async_get_entity_id``：它拿不到已禁用（disabled）的条目，而残留实体
    往往正是被禁用过的那些；直接遍历注册表能把它们一并清掉。
    """
    registry = er.async_get(hass)
    wanted = set(unique_ids)
    if not wanted:
        return 0
    removed = 0
    for ent in list(registry.entities.values()):
        if (getattr(ent, "platform", "") == DOMAIN
                and ent.unique_id in wanted
                and ent.entity_id.startswith(f"{domain}.")):
            registry.async_remove(ent.entity_id)
            removed += 1
            _LOGGER.debug("fnOS 清理实体：%s（%s）",
                          ent.entity_id, ent.unique_id)
    return removed


def forget_dynamic_device(hass, entry, kind, key):
    """删掉已消失的容器/虚拟机设备（仍有实体挂着时留给下轮修剪）。"""
    identifier = device_identifier(entry, kind, key)
    dev_reg = dr.async_get(hass)
    ent_reg = er.async_get(hass)
    for device in dr.async_entries_for_config_entry(dev_reg, entry.entry_id):
        if (DOMAIN, identifier) not in device.identifiers:
            continue
        if er.async_entries_for_device(ent_reg, device.id):
            return False
        name = device.name_by_user or device.name or identifier
        dev_reg.async_remove_device(device.id)
        _LOGGER.info("fnOS 设备已删除：%s（%s）", name, key)
        return True
    return False


def purge_dynamic_entities(hass, entry, domain, keys, owned, known):
    """清理属于已消失设备（``keys`` 里的 ``(kind, key)``）的实体。

    ``owned`` 为 ``unique_id → (kind, key)`` 映射（就地更新），``known`` 同步
    剔除；实体删完后顺手把设备也删掉。返回删除的实体数量。
    """
    total = 0
    for kind, key in keys:
        uids = [uid for uid, owner in owned.items() if owner == (kind, key)]
        if not uids:
            continue
        for uid in uids:
            owned.pop(uid, None)
            known.discard(uid)
        total += remove_entities_by_unique_id(hass, domain, uids)
        forget_dynamic_device(hass, entry, kind, key)
    return total


def _purge_stale_dynamic_entities(hass, entry, snap):
    """启动时清理「设备已被删除、实体还留在注册表」的残留。

    运行期由各平台跟随协调器刷新清理；但如果在 HA 停机期间删掉了容器/虚拟机，
    这里必须补一次——否则设备一直挂着、回归不了。
    """
    dev_reg = dr.async_get(hass)
    ent_reg = er.async_get(hass)
    live = {device_identifier(entry, kind, key)
            for kind, key in live_dynamic_keys(snap)}
    removed = 0
    for ent in list(er.async_entries_for_config_entry(ent_reg, entry.entry_id)):
        if not ent.device_id:
            continue
        device = dev_reg.async_get(ent.device_id)
        if device is None:
            continue
        identifier = next(
            (ident[1] for ident in device.identifiers if ident[0] == DOMAIN),
            None)
        if not identifier:
            continue
        parts = identifier.split(":", 2)
        if len(parts) < 2 or parts[1] not in (KIND_DOCKER, KIND_VM):
            continue
        if identifier in live:
            continue
        ent_reg.async_remove(ent.entity_id)
        removed += 1
    if removed:
        _LOGGER.info("fnOS 清理已删除设备的残留实体：%s 个", removed)
    return removed


async def _async_options_updated(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """保存 options 后即时应用；只处理 options 变化，忽略 entry.data 写回。"""
    info = hass.data.get(DOMAIN, {}).get(entry.entry_id)
    coordinator = info.get("coordinator") if info else None
    if coordinator is None:
        return

    options = dict(entry.options)
    applied = coordinator.applied_options
    if options == applied:
        return

    old_base = applied.get(CONF_WEB_BASE_URL) or ""
    new_base = options.get(CONF_WEB_BASE_URL) or ""
    old_interval = _interval_seconds(applied)
    new_interval = _interval_seconds(options)
    # 先更新快照，避免应用过程中再次触发时重复刷新/重签。
    coordinator.applied_options = options

    if new_interval != old_interval:
        coordinator.update_interval = timedelta(seconds=new_interval)
        # 立即刷新一次，让调度器按新间隔重新排下一轮。
        await coordinator.async_request_refresh()
    if new_base != old_base:
        # 设备 configuration_url 依赖 web_base_url，按新基地址防抖重签。
        origin_mod.schedule_device_links(hass, entry.entry_id)


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry):
    """加载配置条目。"""
    hass.data.setdefault(DOMAIN, {})
    client = FnOsClient(
        host=entry.data["host"],
        port=entry.data.get("port", 5666),
        username=entry.data["username"],
        password=entry.data["password"],
        ssl=entry.data.get("ssl", False),
        auth_token=entry.data.get(DATA_AUTH_TOKEN),
        long_token=entry.data.get(DATA_LONG_TOKEN),
        decrypted_secret=entry.data.get(DATA_DECRYPTED_SECRET),
        device_id=entry.data.get(DATA_DEVICE_ID),
        verify_ssl=entry.data.get(CONF_VERIFY_SSL, True),
    )
    coordinator = FnOsCoordinator(hass, entry, client)
    hass.data[DOMAIN][entry.entry_id] = {
        "client": client,
        "coordinator": coordinator,
    }

    try:
        await coordinator.async_config_entry_first_refresh()
    except UpdateFailed as err:
        await hass.async_add_executor_job(client.close)
        hass.data[DOMAIN].pop(entry.entry_id, None)
        raise ConfigEntryNotReady(str(err)) from err

    # 全局视图 / 悬浮窗模块 / 地址学习（幂等，只注册一次）
    await web_proxy.async_setup_proxy(hass)
    await origin_mod.async_setup_origin(hass)
    await origin_mod.async_load_learned_bases(hass)

    # 停机期间删除的容器/虚拟机：先清残留实体，再按首轮快照补齐设备
    _purge_stale_dynamic_entities(hass, entry, coordinator.data)
    sync_devices_if_needed(hass, entry, coordinator.data)

    @callback
    def _on_refreshed():
        sync_devices_if_needed(hass, entry, coordinator.data)

    entry.async_on_unload(coordinator.async_add_listener(_on_refreshed))
    entry.async_on_unload(entry.add_update_listener(_async_options_updated))

    # 启动重签设备「访问」链接（学习地址已先行加载）
    origin_mod.schedule_initial_link(hass, entry.entry_id)

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry):
    """卸载配置条目。"""
    unload_ok = await hass.config_entries.async_unload_platforms(
        entry, PLATFORMS)
    if unload_ok:
        info = hass.data.get(DOMAIN, {}).pop(entry.entry_id, None)
        if info:
            client = info.get("client")
            if client is not None:
                await hass.async_add_executor_job(client.close)
        # 悬浮窗专用客户端同步关闭
        await hass.async_add_executor_job(
            web_proxy.close_page_client, hass, entry.entry_id)
    return unload_ok


class FnOsEntity(ForcedEntityIdMixin, CoordinatorEntity):
    """fnOS 实体基类：挂接对应设备 + 读协调器快照。

    实体 ID 统一为 ``<domain>.fnos_[<条目>_]<设备>_<用途>``（短英文，见
    :mod:`naming`）；显示名仍是中文。``id_suffix`` 可单独指定 ID 里的用途段
    （默认用 ``suffix``），``device_title`` 用于虚拟机（标题比内部 name 友好）。
    """

    _attr_has_entity_name = True
    #: 子类填自己的平台域（sensor / switch / button / binary_sensor）
    _forced_domain = ""

    def __init__(self, coordinator, entry, kind, key="", suffix="",
                 *, id_suffix=None, device_title=""):
        super().__init__(coordinator)
        self.entry = entry
        self.kind = kind
        self.key = key
        self._attr_suffix = suffix
        self._attr_unique_id = "-".join(
            x for x in (entry.entry_id, kind, key, suffix) if x)
        self._setup_forced_entity_id(
            self._forced_domain,
            entry_token(coordinator.hass, entry),
            device_token(kind, key, device_title),
            suffix if id_suffix is None else id_suffix,
        )

    @property
    def identifier(self):
        return device_identifier(self.entry, self.kind, self.key)

    @property
    def device_info(self):
        return {"identifiers": {(DOMAIN, self.identifier)}}

    @property
    def snap(self):
        return self.coordinator.data or {}

    @property
    def available(self):
        return self.coordinator.last_update_success
