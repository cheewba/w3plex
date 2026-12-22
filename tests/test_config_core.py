import asyncio
from contextlib import AsyncExitStack
from pathlib import Path
from types import SimpleNamespace

import pytest
from lazyplex import create_context
from lazyplex.core.context import branch
from w3ext import Chain

from w3plex import config
from w3plex.exceptions import ConfigError
from w3plex.runner import Runner
from w3plex.security import SecretString
from w3plex.security.errors import PermissionDenied
from w3plex.utils.loader import using_file_opener
from w3plex.w3 import Account


def test_core_preserves_names_and_identity(tmp_path, monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("framework handler ran")

    monkeypatch.setattr(Chain, "connect", unexpected)
    monkeypatch.setattr(Runner, "init_application", unexpected)
    monkeypatch.setattr(Runner, "init_loggers", unexpected)
    path = tmp_path / "main.yaml"
    (tmp_path / "label").touch()
    path.write_text("""\
selected: $chains.example
chains: {example: {name: label}}
applications:
  app: &app {__init__: types:SimpleNamespace, selected: $selected, hex: 0x1234}
links: &links [*app, $applications.app]
other: *links
logging: [{level: DEBUG}]
actions: {}
vars: {}
config: {}
""")
    cfg = config.load_config(path, opener=open, environment={})

    async def check():
        async with AsyncExitStack() as owner:
            tree = await config.build_config(cfg, path, owner=owner)
            assert tree.keys() == cfg.keys()
            assert tree.selected is tree.chains.example
            assert tree.selected.name == "label"
            assert tree.links is tree.other
            assert tree.links[0] is tree.links[1] is tree.applications.app
            assert tree.links[0] == SimpleNamespace(
                selected=tree.selected, hex="0x1234"
            )
            assert tree.logging == [{"level": "DEBUG"}]

    asyncio.run(check())


def test_validate_each_source_before_selection(tmp_path, monkeypatch):
    monkeypatch.setenv("HOST", "private")
    root = tmp_path / "root.yaml"
    root.write_text("group: !include group.yaml\n")
    (tmp_path / "group.yaml").write_text(
        "child: !include {file: tags.yaml, items: [present, absent]}\n"
    )
    (tmp_path / "tags.yaml").write_text(
        "present: {__init__: nonexistent:factory}\nother: !custom ${HOST}\n"
    )
    visited = []

    def validate(path, node):
        visited.append(path.name)
        if path.name == "group.yaml":
            assert node.value[0][1].tag == "!include"
        if path.name == "tags.yaml":
            key, value = node.value[1]
            assert (key.value, value.tag, value.value) == (
                "other",
                "!custom",
                "${HOST}",
            )

    with pytest.raises(ConfigError, match="absent"):
        config.load_config(
            root,
            opener=open,
            environment={},
            strict_items=True,
            validate_source=validate,
        )
    assert visited == ["root.yaml", "group.yaml", "tags.yaml"]


def test_included_readers_use_their_own_snapshot(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "data.txt").write_text("wrong file")
    nested = tmp_path / "nested"
    nested.mkdir()
    path = tmp_path / "root.yaml"
    path.write_text("<<: !include {file: nested/readers.yaml, items: [readers]}\n")
    source = nested / "readers.yaml"
    source.write_text("""\
readers:
  - {__init__: w3plex.utils.loader:FileLoader, file: data.txt, __lazy__: true}
  - {__init__: w3plex.utils.loader:accounts_loader, file: data.txt}
  - {__init__: w3plex.utils.loader:wallets_loader, file: addresses.txt}
""")
    data = nested / "data.txt"
    data.write_bytes(b"01" * 32)
    captured = data.read_bytes()
    data.unlink()
    cfg = config.load_config(path, opener=open, environment={}, strict_items=True)
    declarations = list(config.iter_config_readers(cfg, path))
    assert [r.path for r in declarations] == [data, data, nested / "addresses.txt"]
    assert all(r.source == source for r in declarations)
    assert declarations[0].config_path == "readers.0"

    async def consumer(key):
        async def opener(filename):
            if Path(filename) == data:
                return SimpleNamespace(ref=lambda **kwargs: key)
            assert Path(filename) == nested / "addresses.txt"
            return SimpleNamespace(ref=lambda **kwargs: b"0x" + b"12" * 20)

        async with AsyncExitStack() as owner:
            with using_file_opener(opener):
                tree = await config.build_config(cfg, path, owner=owner)
            lines, accounts, wallets = tree.readers
            reader = await lines()
            (line,) = await reader()
            assert isinstance(line, SecretString)
            assert line.ref(silent=True) == key.decode()
            (account,) = await accounts()
            assert isinstance(account, Account)
            assert wallets == ["0x" + "12" * 20]

    async def check():
        await asyncio.gather(consumer(captured), consumer(b"02" * 32))

    asyncio.run(check())


def test_denied_reader_never_falls_back_to_disk(tmp_path):
    (tmp_path / "lines").write_text("wrong file")
    cfg = {"reader": {"__init__": "w3plex.utils.loader:FileLoader", "file": "lines"}}

    def deny(path):
        raise PermissionDenied()

    async def check():
        async with AsyncExitStack() as owner:
            with using_file_opener(deny):
                tree = await config.build_config(
                    cfg, tmp_path / "root.yaml", owner=owner
                )
            with pytest.raises(PermissionDenied):
                await tree.reader()

    asyncio.run(check())


def test_reader_accepts_a_forward_reference_to_captured_bytes(tmp_path):
    cfg = {
        "reader": {"__init__": "w3plex.utils.loader:FileLoader", "file": "$source"},
        "source": SimpleNamespace(ref=lambda **kwargs: b"captured"),
    }

    async def check():
        async with AsyncExitStack() as owner:
            tree = await config.build_config(cfg, tmp_path / "main.yaml", owner=owner)
            (line,) = await tree.reader()
            assert line.ref(silent=True) == "captured"

    asyncio.run(check())


def test_deferred_core_objects_do_not_share_an_action_cache(tmp_path):
    cfg = {
        "applications": {
            "app": {
                "__init__": "types:SimpleNamespace",
                "__lazy__": True,
                "selected": "$chains.example",
            }
        },
        "chains": {"example": {"name": "local"}},
    }

    async def check():
        async with AsyncExitStack() as owner:
            path = tmp_path / "main.yaml"
            first = await config.build_config(cfg, path, owner=owner)
            second = await config.build_config(cfg, path, owner=owner)
            with create_context({"application": "test"}), branch({"action": "test"}):
                app = await first.applications.app()
                assert app.selected is first.chains.example
                assert await first.applications.app() is app
                assert await second.applications.app() is not app

    asyncio.run(check())


def test_owner_can_join_cancelled_rollback_and_observe_failure(tmp_path):
    async def check():
        closing = asyncio.Event()
        finish = asyncio.Event()

        async def close():
            closing.set()
            await finish.wait()
            raise RuntimeError("cleanup failed")

        cfg = {
            "first": {"__init__": "types:SimpleNamespace", "close": close},
            "invalid": "$missing",
        }
        owner = AsyncExitStack()
        build = asyncio.create_task(
            config.build_config(cfg, tmp_path / "main.yaml", owner=owner)
        )
        await asyncio.wait_for(closing.wait(), 2)
        build.cancel()
        with pytest.raises(asyncio.CancelledError):
            await build
        finish.set()
        with pytest.raises(RuntimeError, match="cleanup failed"):
            await owner.aclose()

    asyncio.run(check())


async def fail_factory(cancel):
    if cancel:
        raise asyncio.CancelledError
    raise ValueError("later factory")


@pytest.mark.parametrize("outcome", ["success", "failure", "cancel"])
def test_core_owns_resources_before_construction(tmp_path, outcome):
    closed = []

    async def close():
        await asyncio.sleep(0)
        closed.append("closed")

    cfg = {"first": {"__init__": "types:SimpleNamespace", "close": close}}
    if outcome != "success":
        cfg["later"] = {
            "__init__": f"{__name__}:fail_factory",
            "cancel": outcome == "cancel",
        }

    async def check():
        owner = AsyncExitStack()
        build = config.build_config(cfg, tmp_path / "config.yaml", owner=owner)
        if outcome == "success":
            tree = await build
            assert not closed
            await owner.aclose()
            await tree.close()
        else:
            with pytest.raises(
                ValueError if outcome == "failure" else asyncio.CancelledError
            ):
                await build
        assert closed == ["closed"]
        await owner.aclose()
        assert closed == ["closed"]

    asyncio.run(check())
