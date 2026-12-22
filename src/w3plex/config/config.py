from __future__ import annotations

import asyncio
import os
import re
from collections import defaultdict
from collections.abc import Awaitable, Callable, Iterator
from contextlib import AsyncExitStack, asynccontextmanager, contextmanager
from dataclasses import dataclass
from inspect import getattr_static, isasyncgen, isawaitable, isclass, isgenerator
from pathlib import Path
from typing import (
    Any,
    cast,
    overload,
)

from lazyplex import Application, ContextScope
from w3ext import Chain

from ..constants import (
    ACTIONS_CFG_KEY,
    APPLICATIONS_CFG_KEY,
    CONTEXT_VARS_KEY,
    VARS_COLLECTION,
)
from ..exceptions import ConfigError
from ..security import ISecretRef
from ..utils import AttrDict, as_future, get_context, get_scope, load_path
from ..utils.loader import get_file_opener, using_file_opener

__all__ = [
    "ConfigReader",
    "ConfigTree",
    "Lazy",
    "build_config",
    "config_loader",
    "iter_config_readers",
]

type NodeConfig = dict[str, Any]
type NodeFactoryOutput[R] = R | Awaitable[R]
type NodeFactory[R] = Callable[[Any, str], NodeFactoryOutput[R]]

COLLECTIONS = (("chains", Chain),)

IMPORT_KEY = "__init__"
VAR_KEY = "__var__"
AS_LAZY_KEY = "__lazy__"
AS_FACTORY_KEY = "__factory__"
ENTITY_RE = re.compile(r"\$([^.].*)$")
LAZY_ITEM_RE = re.compile(r"\$\.(.+)$")

APPLICATIONS_CFG_RE = re.compile(
    (_app_re := r"^.*" + APPLICATIONS_CFG_KEY + r"\.[^.]*") + r"$"
)
ACTION_CONFIG_RE = re.compile(_app_re + r"\." + ACTIONS_CFG_KEY + r"\.([^.]+)$")

empty = object()

_READERS = (
    "w3plex.utils.loader:FileLoader",
    "w3plex.utils.loader:accounts_loader",
    "w3plex.utils.loader:wallets_loader",
)


@dataclass(frozen=True)
class ConfigReader:
    """A declared reader and its source-relative input, before any file access."""

    initializer: str
    source: Path
    path: Path
    config_path: str


def _reader(cfg, source, path) -> ConfigReader | None:
    initializer = cfg.get(IMPORT_KEY)
    if initializer not in _READERS:
        return None
    file = cfg.get("file")
    if isinstance(file, ISecretRef):
        return None
    if not isinstance(file, (str, Path)) or str(file).startswith("$"):
        raise ConfigError(f"{path}: expected a literal reader path")
    source = Path(source)
    return ConfigReader(initializer, source, source.parent / file, path)


def iter_config_readers(cfg: dict, filename: str | Path) -> Iterator[ConfigReader]:
    """List literal built-in reader paths without importing constructors.

    Reject dynamic paths that cannot be checked before construction. Already
    captured byte references need no path and are omitted.
    """
    seen = set()

    def visit(value, source, parts):
        if not isinstance(value, (dict, list)) or id(value) in seen:
            return
        seen.add(id(value))
        source = getattr(value, "__include_path__", source)
        if isinstance(value, dict):
            file_source = getattr(value, "__file_source__", source)
            if parts and (reader := _reader(value, file_source, ".".join(parts))):
                yield reader
            children = value.items()
        else:
            children = enumerate(value)
        for key, child in children:
            yield from visit(child, source, (*parts, str(key)))

    yield from visit(cfg, Path(filename).absolute(), ())


def _get_close(node):
    # Some configured objects synthesize attributes (e.g. application argument
    # decorators). Only actual cleanup methods indicate resource ownership.
    return node.close if callable(getattr_static(node, "close", None)) else None


def validate_relative_path(path, root=None):
    """Find an existing file relative to root. Leave other values unchanged."""
    if not root or not isinstance(path, str):
        return path

    if not os.path.isabs(path):
        joined_path = os.path.join(root, path)
        if os.path.exists(joined_path):
            return joined_path
    return path


def validate_relative_import(path, root=None):
    """Turn an import starting with dots into a full import path."""
    if not root or not isinstance(path, str) or not path.startswith("."):
        return path

    level_up = len(path) - len(path.lstrip(".")) - 1
    base_components = root.split("/")
    if level_up <= len(base_components):
        base_components = base_components[: len(base_components) - level_up]
    else:
        raise ValueError(
            f"Too many leading dots in '{path}' for the given base path '{root}'"
        )

    relative_import = path[level_up + 1 :]
    full_import = ".".join(base_components + relative_import.split("."))
    return full_import.rstrip(".")


class SkipNode(Exception):
    pass


class _ConfigLoader:
    def __init__(self, *, core: bool = False) -> None:
        self.core = core
        self._filters: list[
            tuple[
                Callable[[Any, str], bool],
                NodeFactory[Any],
                str | Callable[[Any], str] | None,
            ]
        ] = []

    def clone(self) -> _ConfigLoader:
        """Copy the node registrations into a separate loader."""
        loader = _ConfigLoader(core=self.core)
        loader._filters = self._filters.copy()
        return loader

    def add_node[F: Callable[..., Any]](
        self,
        flt: Callable[[Any, str], bool] | str,
        collection: str | Callable[[Any], str] | None = None,
    ) -> Callable[[F], F]:
        """Register a node factory using a condition or path expression."""
        predicate = self._regexp_flt(flt) if isinstance(flt, str) else flt

        def inner(fn: F) -> F:
            self._filters.append((predicate, fn, collection))
            return fn

        return inner

    def _regexp_flt(self, regexp: str):
        _regexp = re.compile(regexp)

        def _filter(cfg: dict, path: str) -> bool:
            return _regexp.match(path) is not None

        return _filter

    async def get_node(
        self,
        cfg: Any,
        path: str,
        collections: defaultdict | None = None,
        relative_path: str | None = None,
        prepare: Callable[[Any], Awaitable[Any]] | None = None,
    ) -> Any:
        """Try matching node factories from the last registered to the first."""
        node = cfg
        is_var = isinstance(cfg, dict) and cfg.pop(VAR_KEY, False)
        for flt, node_fn, collection in self._filters[::-1]:
            # check filters as LIFO
            if flt(cfg, path):
                try:
                    node = await as_future(node_fn(cfg, path))
                    if prepare is not None:
                        node = await prepare(node)
                    if node is not None and collection and collections is not None:
                        if isinstance(collection, Callable):
                            collection = collection(node)
                        collections[collection][path.rsplit(".", 1)[-1]] = node
                    break
                except SkipNode:
                    continue

        if is_var:
            if collections is None:
                raise ConfigError("Variables require a config collection")
            collections[VARS_COLLECTION][path.split(".")[-1]] = node

        return node

    async def parse(self, cfg: dict, cfg_path: str) -> ConfigTree:
        """Build the config tree and resolve its object references.

        Readers use the current file opener context. The tree owns resources from
        the start of construction and closes them if construction fails.

        Args:
            cfg: Config data to turn into a tree.
            cfg_path: Config filename used to resolve relative file paths.

        Returns:
            A ConfigTree containing the created objects and named collections.
        """
        tree = ConfigTree()
        await populate_config_tree(tree, cfg, cfg_path, loader=self)
        return tree

    async def _populate(self, target: ConfigTree, cfg: dict, cfg_path: str) -> None:
        collections = defaultdict(AttrDict)
        memo = {}
        active = set()
        resources = target._resources
        owned: set[int] = set()
        root = os.path.abspath(cfg_path)

        async def own(node):
            if isgenerator(node):
                node = resources.enter_context(contextmanager(lambda: node)())
            elif isasyncgen(node):
                node = await resources.enter_async_context(
                    asynccontextmanager(lambda: node)()
                )
            elif id(node) not in owned and callable(close := _get_close(node)):
                owned.add(id(node))

                async def cleanup():
                    result = close()
                    if isawaitable(result):
                        await result

                resources.push_async_callback(cleanup)
            return node

        async def reference(name):
            parts = tuple(name.split("."))
            current = cfg
            prefix: tuple[str, ...] = ()
            source = root
            for part in parts:
                source = getattr(current, "__include_path__", source)
                try:
                    if isinstance(current, dict):
                        current = current[part]
                    elif isinstance(current, list):
                        current = current[int(part)]
                    else:
                        break
                    prefix += (part,)
                except (KeyError, IndexError, ValueError):
                    break
            else:
                return await parse(current, parts, source)
            if not prefix:
                raise ConfigError(f"Can't resolve config item: {name}")
            resolved = await parse(current, prefix, source)
            return _resolve_segments(resolved, parts[len(prefix) :], name)

        async def parse(value, parts, source):
            # Framework dispatch depends on the path. Core YAML aliases share a node.
            identity = (
                id(value) if self.core and isinstance(value, (dict, list)) else parts
            )
            if identity in memo:
                return memo[identity]
            path = ".".join(parts)
            if identity in active:
                raise ConfigError(f"Circular config reference: {path}")
            active.add(identity)
            try:
                source = getattr(value, "__include_path__", source)
                directory = os.path.dirname(source)
                if isinstance(value, dict):
                    parsed = AttrDict()
                    for key, child in value.items():
                        parsed[key] = await parse(child, (*parts, str(key)), source)
                    if self.core and parts:
                        file_source = getattr(value, "__file_source__", source)
                        if reader := _reader(parsed, file_source, path):
                            parsed["file"] = str(reader.path)
                    value = (
                        await self.get_node(parsed, path, collections, directory, own)
                        if parts
                        else parsed
                    )
                elif isinstance(value, list):
                    value = [
                        await parse(child, (*parts, str(i)), source)
                        for i, child in enumerate(value)
                    ]
                    value = await self.get_node(
                        value, path, collections, directory, own
                    )
                elif isinstance(value, str):
                    if match := ENTITY_RE.fullmatch(value):
                        value = await reference(match.group(1))
                    elif LAZY_ITEM_RE.fullmatch(value):
                        value = LazyVar(value, path, loader=self)
                    elif not self.core:
                        value = validate_relative_path(value, directory)
                memo[identity] = value
                return value
            finally:
                active.remove(identity)

        tree = await parse(cfg, (), root)
        task = asyncio.current_task()
        if self.core and task is not None and task.cancelling():
            raise asyncio.CancelledError
        target.update(cast(dict[str, Any], tree))
        target._collections = collections
        target._loaded = True


class ConfigTree(AttrDict):
    """Provide config values, named collections and cleanup for owned resources."""

    def __init__(
        self,
        tree=None,
        collections: dict[str, AttrDict] | None = None,
    ):
        super().__init__(tree if tree is not None else {})
        self._collections = collections if collections is not None else {}
        self._resources = AsyncExitStack()
        self._loaded = tree is not None
        self._cleanup: asyncio.Task[None] | None = None

    def get_collection(self, name: str):
        """Return a named collection, or None when it is absent."""
        return self._collections.get(name)

    def get_collections(self):
        """Return a copy of the mapping of named collections."""
        return dict(self._collections)

    async def close(self):
        """Join one cleanup task, preserving its result across cancelled waiters."""
        if self._cleanup is None:
            self._cleanup = asyncio.create_task(self._resources.aclose())
            self._cleanup.add_done_callback(
                lambda task: None if task.cancelled() else task.exception()
            )
        await asyncio.shield(self._cleanup)


async def populate_config_tree(
    tree: ConfigTree,
    cfg: dict,
    cfg_path: str,
    *,
    loader: _ConfigLoader | None = None,
) -> None:
    """Build an existing tree that owns resources from the start of construction.

    Failed construction starts the tree's own cleanup. Cancelled callers can
    await tree.close() again to join that cleanup and observe its result.
    """
    if tree._loaded or tree._cleanup is not None:
        raise RuntimeError("Config tree is already loaded or closed")
    try:
        await (loader or config_loader)._populate(tree, cfg, cfg_path)
    except BaseException:
        await tree.close()
        raise


def _resolve_segments(value, segments, path):
    for segment in segments:
        try:
            if isinstance(value, dict):
                value = value[segment]
            elif isinstance(value, (list, tuple)):
                value = value[int(segment)]
            else:
                value = getattr(value, segment)
        except (KeyError, IndexError, ValueError, AttributeError) as error:
            raise ConfigError(f"Can't resolve {path} to value") from error
    return value


config_loader = _ConfigLoader()


def _entity_filter(cfg: Any, path: str) -> bool:
    return isinstance(cfg, dict) and IMPORT_KEY in cfg


async def build_config(
    cfg: dict[str, Any], filename: str | Path, *, owner: AsyncExitStack
) -> ConfigTree:
    """Build trusted configuration without framework handlers.

    The caller's stack retains cleanup even if construction is cancelled.
    Readers inherit the current file opener, including deferred readers.
    """
    loader = _ConfigLoader(core=True)

    @loader.add_node(_entity_filter)
    def construct(cfg, path):
        kwargs = dict(cfg)
        name = kwargs.pop(IMPORT_KEY)
        return _initializer(name)(**kwargs)

    @loader.add_node(_lazy_filter)
    def defer(cfg, path):
        return Lazy(cfg, path, loader=loader)

    tree = ConfigTree()
    owner.push_async_callback(tree.close)
    await populate_config_tree(tree, cfg, os.fspath(filename), loader=loader)
    return tree


def _initializer(name):
    init = load_path(name)
    if not callable(init):
        raise ConfigError(f"Config initializer '{name}' is not callable")
    return init


def _get_entity_collection(entity: Any) -> str:
    for collection, cls in COLLECTIONS:
        if isinstance(entity, cls):
            return collection
    return ""


@config_loader.add_node(_entity_filter, _get_entity_collection)
async def entity_factory(cfg: NodeConfig, path: str) -> NodeFactoryOutput:
    """Create a configured object, or delay it if it needs Lazy values."""
    conf = dict(cfg)  # create a copy to modify it
    init_path = conf.pop(IMPORT_KEY)
    init = _initializer(init_path)

    if isinstance(init, Application):
        # for application there's another protocol
        raise SkipNode

    if isclass(init) and issubclass(init, Chain):
        return await load_chain(conf, path, init)
    if any(isinstance(val, Lazy) and not val.as_lazy for val in cfg.values()):
        return await lazy_factory(cfg, path)
    return await as_future(init(**conf))


@overload
async def load_chain(cfg: NodeConfig, path: str) -> Chain: ...
@overload
async def load_chain[R: Chain](cfg: NodeConfig, path: str, cls: type[R]) -> R: ...


@config_loader.add_node(
    r"^chains\.[^.]+$", "chains"
)  # default location for chains in config file
async def load_chain(
    cfg: NodeConfig, path: str, cls: type[Chain] | None = None
) -> Chain:
    """Connect a chain and load the tokens listed in its config."""
    cls = cls or Chain
    if isinstance(rpc := cfg.get("rpc"), str) and "${" in rpc:
        raise ConfigError(f"{path}: set the RPC environment variable {rpc}")
    erc20 = cfg.pop("erc20", None)
    chain = await cls.connect(name=path.rsplit(".", 1)[-1], **cfg)
    try:
        if erc20:
            await asyncio.gather(
                *[chain.load_token(token, cache_as=key) for key, token in erc20.items()]
            )
    except BaseException:
        await chain.close()
        raise
    return chain


def _contains_lazy(value: Any) -> bool:
    if isinstance(value, str):
        return LAZY_ITEM_RE.fullmatch(value) is not None
    if isinstance(value, dict):
        return any(_contains_lazy(child) for child in value.values())
    if isinstance(value, list):
        return any(_contains_lazy(child) for child in value)
    return isinstance(value, Lazy) and not value.as_lazy


def _lazy_filter(cfg: Any, path: str) -> bool:
    if not isinstance(cfg, dict):
        return False
    if cfg.get(AS_LAZY_KEY, False) or cfg.get(AS_FACTORY_KEY, False):
        return True
    if IMPORT_KEY in cfg:
        return _contains_lazy(cfg)
    return any(
        isinstance(value, str) and LAZY_ITEM_RE.fullmatch(value) is not None
        for value in cfg.values()
    )


@config_loader.add_node(_lazy_filter)
async def lazy_factory(cfg: NodeConfig, path: str) -> dict[str, Any] | Lazy[Any]:
    """Create a Lazy value, or keep application and action settings as dictionaries."""
    if APPLICATIONS_CFG_RE.match(path) or ACTION_CONFIG_RE.match(path):
        # Application and Action can't be Lazy instance
        # but seems they have a field expected to be a Lazy
        output = dict(cfg)
        for key, val in cfg.items():
            if isinstance(val, str) and LAZY_ITEM_RE.match(val):
                output[key] = LazyVar(val, f"{path}.{key}")
        return output

    return Lazy(cfg, path)


class Lazy[T]:
    """Create a value when called and cache it unless configured as a factory."""

    _as_factory = False
    _as_lazy = False

    def __init__(
        self, cfg: NodeConfig, path: str, *, loader: _ConfigLoader = config_loader
    ):
        cfg = dict(cfg)
        self._as_lazy = cfg.pop(AS_LAZY_KEY, False)
        self._as_factory = cfg.pop(AS_FACTORY_KEY, False)

        self.cfg = cfg
        self.path = path
        self._loader = loader
        self._file_opener = get_file_opener()
        self._resources = AsyncExitStack()

    @property
    def as_lazy(self):
        """Return whether argument handling should leave this value for a later call."""
        return self._as_lazy or self._as_factory

    @property
    def as_factory(self):
        """Return whether each call creates a new value instead of using a cached one."""
        return self._as_factory

    @property
    def type(self) -> type[T] | None:
        """Return the cached value's type, or the configured class if it is known."""
        if (cached := getattr(self, "_cached", empty)) is not empty:
            return cast(type[T], type(cached))
        initializer = getattr(self, "cfg", {}).get(IMPORT_KEY)
        cls = load_path(initializer) if initializer else None
        return cls if isinstance(cls, type) else None

    def _resolve_path(self, path: str, variables: dict[str, Any]) -> Any:
        """
        Resolves a dot-separated path against the provided variables.
        Each segment can resolve as:
        - Mapping key (dict-like)
        - Object attribute (getattr)
        - Iterable/sequence index (when the segment is an integer)
        """
        if not isinstance(path, str):
            raise TypeError("path must be a string")

        return _resolve_segments(variables, filter(None, path.split(".")), path)

    def _set_cached(self, value: T):
        if not self._loader.core and get_scope() == ContextScope.action:
            ctx = get_context()
            if ctx is None:
                raise ConfigError("Lazy action cache requires an application context")
            ctx.setdefault("_lazy_cache", {})[self.path] = value
        else:
            # when scope is an application, behave like a singleton
            self._cached = value

    def _get_cached(self) -> T | object:
        if not self._loader.core and get_scope() == ContextScope.action:
            ctx = get_context() or {}
            cache = ctx.get("_lazy_cache") or {}
            return cache.get(self.path, empty)
        else:
            return getattr(self, "_cached", empty)

    async def __call__(self, **kwargs) -> T:
        if not self.as_factory and (value := self._get_cached()) is not empty:
            return cast(T, value)

        kw = dict(self.cfg)
        kw.update(kwargs)

        ctx = get_context() or {}

        variables = {
            "vars": ctx.get(CONTEXT_VARS_KEY) or {},
            "context": ctx,
        }

        async def resolve(value):
            if isinstance(value, str) and (match := LAZY_ITEM_RE.match(value)):
                value = self._resolve_path(match.group(1), variables)
            if isinstance(value, Lazy) and not value.as_lazy:
                return await value()
            if self._loader.core and not _contains_lazy(value):
                return value
            if isinstance(value, dict):
                return {key: await resolve(child) for key, child in value.items()}
            if isinstance(value, list):
                return [await resolve(child) for child in value]
            return value

        kw = await resolve(kw)
        with using_file_opener(self._file_opener):
            value = cast(T, await self._loader.get_node(kw, self.path))
            if isgenerator(value):
                generator = value
                value = self._resources.enter_context(
                    contextmanager(lambda: generator)()
                )
            elif isasyncgen(value):
                generator = value
                value = await self._resources.enter_async_context(
                    asynccontextmanager(lambda: generator)()
                )
            elif callable(close := _get_close(value)):

                async def cleanup():
                    result = close()
                    if isawaitable(result):
                        await result

                self._resources.push_async_callback(cleanup)
        if not self.as_factory:
            self._set_cached(cast(T, value))
        return cast(T, value)

    async def close(self):
        """Close resources created by this lazy value or its factory calls."""
        resources = getattr(self, "_resources", None)
        if resources is not None:
            await resources.aclose()


class LazyVar[T](Lazy[T]):
    def __init__(self, var: str, path: str, *, loader: _ConfigLoader = config_loader):
        self._as_lazy = False
        self._loader = loader
        self.var = var
        self.path = path

    async def __call__(self, **kwargs) -> T:
        if (value := self._get_cached()) is not empty:
            return cast(T, value)

        ctx = get_context() or {}

        variables = {
            "vars": ctx.get(CONTEXT_VARS_KEY) or {},
            "context": ctx,
        }
        match = LAZY_ITEM_RE.match(self.var)
        if match is None:
            raise ConfigError(f"Invalid lazy variable: {self.var}")
        value = self._resolve_path(match.group(1), variables)
        if isinstance(value, Lazy) and not value.as_lazy:
            value = await value()
        resolved = cast(T, value)
        self._set_cached(resolved)
        return resolved
