"""Synthetic handler tests for SX-02 descendant authorization."""
import pytest

from sentinelx_core.handlers.fileops import make_list_handler, make_search_handler
from sentinelx_core.policy import Policy


@pytest.fixture
def workspace(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / "ordinary.txt").write_text("marker ordinary", encoding="utf-8")
    (root / ".hidden").mkdir()
    (root / ".hidden" / "inside.txt").write_text("marker hidden", encoding="utf-8")
    (root / "protected").mkdir()
    (root / "protected" / "inside.txt").write_text("marker protected", encoding="utf-8")
    (root / "private.key").write_text("marker synthetic", encoding="utf-8")
    p = Policy.from_dict({"file_ops": {
        "paths": [{"path": str(root), "access": "rw"}],
        "deny_hidden": True,
        "denied_paths": [str(root / "protected")],
        "denied_patterns": ["*.key"],
    }})
    return root, p


@pytest.mark.asyncio
async def test_list_filters_excluded_descendants(workspace):
    root, p = workspace
    out = await make_list_handler(p)({
        "path": str(root), "depth": 5, "show_hidden": True,
    })
    assert {e["name"] for e in out["entries"]} == {"ordinary.txt"}


@pytest.mark.asyncio
async def test_search_filters_excluded_descendants(workspace):
    root, p = workspace
    out = await make_search_handler(p)({"path": str(root), "pattern": "marker"})
    assert {m["file"] for m in out["matches"]} == {"ordinary.txt"}
    assert out["files_searched"] == 1


@pytest.mark.asyncio
async def test_list_filters_denied_links(workspace):
    root, p = workspace
    (root / "allowed-link").symlink_to(root / "ordinary.txt")
    (root / "denied-link").symlink_to(root / "private.key")
    out = await make_list_handler(p)({"path": str(root), "show_hidden": True})
    assert {e["name"] for e in out["entries"]} == {"ordinary.txt", "allowed-link"}
