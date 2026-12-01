"""Engine plugin registry."""

from __future__ import annotations

from vncc.engines.base import EnginePlugin

_REGISTRY: dict[str, EnginePlugin] = {}
_BUILTINS_LOADED = False


def register_engine(plugin: EnginePlugin) -> None:
    """Register an EnginePlugin instance by its engine_id."""
    _REGISTRY[plugin.engine_id] = plugin


def unregister_engine(engine_id: str) -> None:
    """Remove an EnginePlugin from the registry (mainly for testing)."""
    _REGISTRY.pop(engine_id, None)


def load_builtin_engines() -> None:
    """Load all available built-in engine plugins idempotently."""
    global _BUILTINS_LOADED
    if _BUILTINS_LOADED:
        return
    _BUILTINS_LOADED = True

    from vncc.engines.artemis import ArtemisPlugin
    from vncc.engines.bgi import BgiPlugin
    from vncc.engines.catsystem2 import CatSystem2Plugin
    from vncc.engines.ikura import IkuraPlugin
    from vncc.engines.kirikiri_kag import KirikiriKagPlugin
    from vncc.engines.kirikiri_psb import KirikiriPsbPlugin
    from vncc.engines.kogado import KogadoPlugin
    from vncc.engines.leaf import LeafPlugin
    from vncc.engines.lightvn import LightVnPlugin
    from vncc.engines.lucasystem import LucaSystemPlugin
    from vncc.engines.majiro import MajiroPlugin
    from vncc.engines.nscripter import NScripterPlugin
    from vncc.engines.qlie import QliePlugin
    from vncc.engines.renpy import RenPyPlugin
    from vncc.engines.siglus import SiglusPlugin
    from vncc.engines.softpal import SoftpalPlugin
    from vncc.engines.tyrano import TyranoPlugin
    from vncc.engines.typemoon import TypeMoonPlugin
    from vncc.engines.unity import UnityPlugin
    from vncc.engines.willplus import WillPlusPlugin
    from vncc.engines.yuris import YurisPlugin

    for plugin in (
        SiglusPlugin(),
        ArtemisPlugin(),
        TyranoPlugin(),
        KirikiriPsbPlugin(),
        KirikiriKagPlugin(),
        UnityPlugin(),
        BgiPlugin(),
        WillPlusPlugin(),
        YurisPlugin(),
        RenPyPlugin(),
        CatSystem2Plugin(),
        NScripterPlugin(),
        LucaSystemPlugin(),
        QliePlugin(),
        MajiroPlugin(),
        LeafPlugin(),
        SoftpalPlugin(),
        TypeMoonPlugin(),
        KogadoPlugin(),
        LightVnPlugin(),
        IkuraPlugin(),
    ):
        register_engine(plugin)


def get_engine(engine_id: str) -> EnginePlugin:
    """Look up a registered EnginePlugin by engine_id."""
    load_builtin_engines()
    if engine_id not in _REGISTRY:
        available = ", ".join(sorted(_REGISTRY)) or "(none)"
        raise KeyError(f"Unknown engine {engine_id!r}. Available: {available}")
    return _REGISTRY[engine_id]


def list_engines() -> list[EnginePlugin]:
    """Return all registered EnginePlugin instances sorted by engine_id."""
    load_builtin_engines()
    return [_REGISTRY[k] for k in sorted(_REGISTRY)]
