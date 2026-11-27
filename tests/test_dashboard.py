import asyncio

from rich.text import Text

from w3plex.plugins.dashboard import DashboardManager, DashboardPage


def test_dashboard_renders_and_restarts():
    manager = DashboardManager()
    manager.set_keyboard_enabled(False)
    manager.set_loguru_capture_enabled(False)
    level = manager.get_or_create_level()
    page = DashboardPage("Status", level)
    level.add_page(page)

    async def show_status():
        for status in ("Starting work", "Work complete"):
            page.set_renderable(Text(status))
            try:
                await manager.start()
                await manager.start()
                assert manager.is_running
                manager.refresh()
            finally:
                await manager.stop()
            await manager.stop()
            assert not manager.is_running

    with manager.console.capture() as captured:
        asyncio.run(show_status())

    output = captured.get()
    assert "Starting work" in output
    assert "Work complete" in output
