"""Switch platform for Ankuoo REC switches."""

from __future__ import annotations

from datetime import timedelta
import logging
from typing import Any

import probatio

from homeassistant.components.switch import (
    PLATFORM_SCHEMA as SWITCH_PLATFORM_SCHEMA,
    SwitchDeviceClass,
    SwitchEntity,
)
from homeassistant.const import CONF_HOST, CONF_MAC, CONF_NAME
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError, PlatformNotReady
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.device_registry import format_mac
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.typing import ConfigType, DiscoveryInfoType

from .protocol import RecClient

_LOGGER = logging.getLogger(__name__)

SCAN_INTERVAL = timedelta(seconds=10)
CONF_DEVICE_TYPE = "device_type"

PLATFORM_SCHEMA = SWITCH_PLATFORM_SCHEMA.extend(
    {
        probatio.Required(CONF_HOST): cv.string,
        probatio.Required(CONF_MAC): cv.string,
        probatio.Optional(CONF_NAME, default="Rec switch"): cv.string,
        probatio.Optional(CONF_DEVICE_TYPE, default=0xDF): cv.positive_int,
    }
)


async def async_setup_platform(
    hass: HomeAssistant,
    config: ConfigType,
    async_add_entities: AddEntitiesCallback,
    discovery_info: DiscoveryInfoType | None = None,
) -> None:
    """Set up the switch from YAML."""
    mac = format_mac(config[CONF_MAC])
    client = RecClient(
        config[CONF_HOST], bytes.fromhex(mac.replace(":", "")), config[CONF_DEVICE_TYPE]
    )
    try:
        await client.open()
    except OSError as err:
        raise PlatformNotReady(f"Cannot open UDP port: {err}") from err
    async_add_entities([RecSwitch(client, config[CONF_NAME], mac)], True)


class RecSwitch(SwitchEntity):
    """An Ankuoo REC switch."""

    _attr_device_class = SwitchDeviceClass.OUTLET

    def __init__(self, client: RecClient, name: str, mac: str) -> None:
        self._client = client
        self._attr_name = name
        self._attr_unique_id = mac
        self._attr_available = False

    async def async_added_to_hass(self) -> None:
        self._client.on_report = self._handle_report

    async def async_will_remove_from_hass(self) -> None:
        self._client.close()

    def _handle_report(self, is_on: bool) -> None:
        """The switch announced a change, e.g. its button was pressed."""
        self._attr_is_on = is_on
        self._attr_available = True
        self.async_write_ha_state()

    async def async_update(self) -> None:
        try:
            self._attr_is_on = await self._client.get_state()
        except (TimeoutError, OSError) as err:
            if self._attr_available:
                _LOGGER.warning("%s is not responding: %s", self.name, err)
            self._attr_available = False
        else:
            self._attr_available = True

    async def _set(self, on: bool) -> None:
        try:
            self._attr_is_on = await self._client.set_state(on)
        except (TimeoutError, OSError) as err:
            raise HomeAssistantError(f"{self.name} is not responding: {err}") from err
        self._attr_available = True

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self._set(True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self._set(False)
