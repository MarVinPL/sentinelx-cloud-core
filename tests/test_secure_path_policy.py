"""SX-01 policy tests using synthetic paths only."""
import pytest
from sentinelx_core.policy import Policy


def policy(root, **rules):
    return Policy.from_dict({"file_ops": {
        "paths": [{"path": str(root), "access": "rw"}],
        **rules,
    }})


def test_deny_overrides_allow(tmp_path):
    denied = tmp_path / "protected"
    p = policy(tmp_path, denied_paths=[str(denied)])
    for write in (False, True):
        assert p.resolve_path(str(denied / "ordinary"), need_write=write) is None
        assert p.resolve_path(str(tmp_path / "protected-other"), need_write=write) is not None


def test_hidden_and_patterns(tmp_path):
    p = policy(tmp_path, deny_hidden=True, denied_patterns=["*.key"])
    for name in (".env", ".ssh/ordinary", "nested/private.key"):
        assert p.resolve_path(str(tmp_path / name)) is None
        assert p.resolve_path(str(tmp_path / name), need_write=True) is None
    assert p.resolve_path(str(tmp_path / "ordinary.txt")) is not None


def test_symlink_to_denied_and_hidden_alias(tmp_path):
    protected = tmp_path / "protected"
    protected.mkdir()
    ordinary = tmp_path / "ordinary"
    ordinary.mkdir()
    try:
        (tmp_path / "alias").symlink_to(protected, target_is_directory=True)
        (tmp_path / ".alias").symlink_to(ordinary, target_is_directory=True)
    except OSError:
        pytest.skip("symlink unavailable")
    p = policy(tmp_path, deny_hidden=True, denied_paths=[str(protected)])
    assert p.resolve_path(str(tmp_path / "alias" / "file")) is None
    assert p.resolve_path(str(tmp_path / ".alias" / "file")) is None


@pytest.mark.parametrize("rules", [
    {"deny_hidden": "true"}, {"deny_hidden": None},
    {"denied_paths": "somewhere"}, {"denied_paths": ["relative"]},
    {"denied_patterns": [3]}, {"denied_patterns": [""]},
    {"denied_patterns": ["a/b"]}, {"deny_hiden": True},
])
def test_bad_configuration(tmp_path, rules):
    with pytest.raises(ValueError):
        policy(tmp_path, **rules)


def test_legacy_default(tmp_path):
    p = policy(tmp_path)
    assert p.resolve_path(str(tmp_path / ".gitignore"), need_write=True) is not None
    assert p.resolve_path(str(tmp_path.parent / "outside")) is None
