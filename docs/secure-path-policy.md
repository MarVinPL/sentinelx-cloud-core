# Secure path policy (SX-01)

Under `file_ops`, `deny_hidden` is a boolean (default false), `denied_paths` is a list of absolute path prefixes, and `denied_patterns` is a list of case-sensitive glob patterns matching individual path components. Both lists default to empty. Denials override read and write grants. Example:

```yaml
file_ops:
  deny_hidden: true
  denied_paths: [/srv/example/protected]
  denied_patterns: ['*.key', 'id_ed25519*']
  paths:
    - path: /srv/example
      access: rw
```

## Symlink handling

When any exclusion is enabled, symbolic links are permitted only after component-by-component validation of the requested path and intermediate link targets. Denials override grants throughout resolution. Link targets must be within a configured grant or an ancestor of one; the final canonical destination must satisfy the requested r/rw access. Parent traversal is rejected and link expansion is bounded to 40 links. Resolution errors cause denial. Configurations without exclusions retain legacy symlink resolution. Nonexistent ordinary destinations remain supported. These checks are not atomic with later filesystem operations; race-resistant access is a separate requirement.

This is only the central path-policy foundation, not a complete security boundary. Recursive handlers, transfer paths, race-resistant filesystem access, arbitrary execution, OS permissions, Git and CI integration are follow-up issues. Filename patterns cannot identify every private key or secret. Do not broaden live grants or deploy until the parent EPIC acceptance criteria are met.
