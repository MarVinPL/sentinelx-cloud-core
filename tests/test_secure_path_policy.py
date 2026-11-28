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


def test_invalid_path(tmp_path):
    p = policy(tmp_path, deny_hidden=True)
    assert p.resolve_path(str(tmp_path / "bad") + "\x00") is None


def test_cyclic_symlink(tmp_path):
    link = tmp_path / "loop"
    try:
        link.symlink_to(link)
    except OSError:
        pytest.skip("symlink unavailable")
    assert policy(tmp_path, deny_hidden=True).resolve_path(str(link)) is None


def test_parent_traversal_with_exclusions(tmp_path):
    p = policy(tmp_path, deny_hidden=True)
    assert p.resolve_path(str(tmp_path / "ordinary" / ".." / "file")) is None


def test_invalid_denied_prefix(tmp_path):
    with pytest.raises(ValueError):
        policy(tmp_path, denied_paths=[str(tmp_path / ".." / "protected")])


def test_null_legacy_block():
    assert Policy.from_dict({"file_ops": None}).file_ops_paths == ()


def test_nested_rw_cannot_override_deny(tmp_path):
    protected = tmp_path / "protected"
    p = Policy.from_dict({"file_ops": {
        "paths": [
            {"path": str(tmp_path), "access": "r"},
            {"path": str(protected), "access": "rw"},
        ],
        "denied_paths": [str(protected)],
    }})
    assert p.resolve_path(str(protected / "file"), need_write=True) is None


def test_cyclic_symlink_ancestor(tmp_path):
    link = tmp_path / "loop"
    try:
        link.symlink_to(link, target_is_directory=True)
    except OSError:
        pytest.skip("symlink unavailable")
    p = policy(tmp_path, deny_hidden=True)
    assert p.resolve_path(str(link / "new.txt"), need_write=True) is None


def test_new_destination_allowed(tmp_path):
    p = policy(tmp_path, deny_hidden=True)
    assert p.resolve_path(str(tmp_path / "new" / "file.txt"), need_write=True) == (
        tmp_path / "new" / "file.txt"
    ).resolve()


def test_intermediate_symlink_denied(tmp_path):
    ordinary = tmp_path / "ordinary"
    ordinary.mkdir()
    protected = tmp_path / ".protected"
    protected.mkdir()
    try:
        (protected / "next").symlink_to(ordinary, target_is_directory=True)
        (tmp_path / "alias").symlink_to(
            protected / "next", target_is_directory=True
        )
    except OSError:
        pytest.skip("symlink unavailable")
    p = policy(tmp_path, deny_hidden=True)
    for write in (False, True):
        assert p.resolve_path(
            str(tmp_path / "alias" / "file.txt"), need_write=write
        ) is None


def test_symlink_policy_opt_in(tmp_path):
    ordinary = tmp_path / "ordinary"
    ordinary.mkdir()
    link = tmp_path / "alias"
    try:
        link.symlink_to(ordinary, target_is_directory=True)
    except OSError:
        pytest.skip("symlink unavailable")
    assert policy(tmp_path, deny_hidden=True).resolve_path(str(link)) == ordinary.resolve()
    assert policy(tmp_path).resolve_path(str(link)) == ordinary.resolve()


def test_allowed_relative_symlink_chain(tmp_path):
    ordinary = tmp_path / "ordinary"
    ordinary.mkdir()
    (tmp_path / "first").symlink_to("second", target_is_directory=True)
    (tmp_path / "second").symlink_to("ordinary", target_is_directory=True)
    p = policy(tmp_path, deny_hidden=True)
    for write in (False, True):
        assert p.resolve_path(str(tmp_path / "first" / "new.txt"), need_write=write) == (
            ordinary / "new.txt"
        ).resolve()


def test_symlink_read_only_destination(tmp_path):
    ordinary = tmp_path / "ordinary"
    ordinary.mkdir()
    (tmp_path / "alias").symlink_to(ordinary, target_is_directory=True)
    p = Policy.from_dict({"file_ops": {
        "paths": [{"path": str(tmp_path), "access": "r"}],
        "deny_hidden": True,
    }})
    assert p.resolve_path(str(tmp_path / "alias")) == ordinary.resolve()
    assert p.resolve_path(str(tmp_path / "alias"), need_write=True) is None


def test_symlink_outside_grant(tmp_path):
    root = tmp_path / "allowed"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "alias").symlink_to(outside, target_is_directory=True)
    assert policy(root, deny_hidden=True).resolve_path(str(root / "alias")) is None
