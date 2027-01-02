# Findings file, version 1

`soroban-sec` can write its findings to a JSON file that other tools read. It is
designed for a fuzzer that turns a finding into a test proving the bug, so each
entry says which function to call, with which parameters, and who signs.

```bash
soroban-sec . --format findings -o findings.json
```

- Schema: [`finding-format.schema.json`](finding-format.schema.json)
- Full example: [`finding-format.example.json`](finding-format.example.json)

Both are checked against the real output in `crates/soroban-sec/tests/finding_format.rs`.

## Example

One finding, from a `transfer` that authorizes the recipient instead of the sender:

```json
{
  "format": "soroban-findings",
  "version": 1,
  "tool": { "name": "soroban-sec", "version": "x.y.z" },
  "findings": [
    {
      "fingerprint": "fc3f01c786e73c0c",
      "rule": "SSDK027",
      "rule_name": "wrong-address-authorized",
      "severity": "critical",
      "confidence": "medium",
      "message": "`transfer` changes what belongs to `from`, but only `to` authorizes the call",
      "file": "audit_misses.rs",
      "line": 32,
      "contract": "Vault",
      "function": "transfer",
      "parameters": [
        { "name": "from", "type": "Address" },
        { "name": "to", "type": "Address" },
        { "name": "amount", "type": "i128" }
      ],
      "involved": [
        { "role": "signer", "parameter": "to" },
        { "role": "affected", "parameter": "from" }
      ]
    }
  ]
}
```

A test can be read straight off it: create `from` and `to`, let only `to` sign, call
`transfer(from, to, amount)`, and check that the balance of `from` did not change.

## Fields

| field | meaning |
|-------|---------|
| `fingerprint` | Identity of the finding; see below. |
| `rule`, `rule_name` | Permanent rule id and its name, as in [`rules.md`](rules.md). |
| `severity` | `info`, `low`, `medium`, `high` or `critical`. |
| `confidence` | `low`, `medium` or `high`. |
| `message` | For people. The wording can change in any release. |
| `file` | Path relative to the scanned directory. `null` if the finding comes from a compiled module. |
| `line` | For display. May be `null`. |
| `contract` | The contract type. `null` if the finding is not inside an entrypoint, for example in a helper function. |
| `function` | The enclosing function. May be `null`. |
| `parameters` | The entrypoint's parameters in call order, without `Env`. Empty if `contract` is `null`. |
| `involved` | The parameters that matter to the bug. May be empty. |

`type` is the type as the scanner prints it. Type aliases are not resolved.

### Roles

| role | the parameter is |
|------|------------------|
| `signer` | an address whose `require_auth` is called, directly or through a helper |
| `affected` | the address that loses value or whose data changes |
| `recipient` | the address that receives tokens |
| `amount` | the amount that is not checked |
| `new_admin` | the address that becomes admin or owner |

One parameter can have several roles. A parameter inside a struct is written as a
path, such as `request.user`.

If no `signer` is listed, no parameter signs. The contract may still authorize an
address it loads from storage.

`signer` is filled in for every finding inside an entrypoint. The other roles are set
by SSDK001, SSDK027, SSDK030 and SSDK034.

## Fingerprints

A fingerprint is computed from the rule, file, contract, function and involved
parameters. It does not change when lines move or a message is reworded. It does
change when the function, the file or one of those parameters is renamed.

If one function has several otherwise identical findings, they are numbered in source
order, so adding or fixing one can change the fingerprints of the later ones.

Paths are relative to the scanned directory. Scan the same directory each time to get
the same fingerprints.

`--write-baseline` records these fingerprints. Baselines written by 0.3.0 or earlier
contain the line number instead; they still work, and writing the baseline again moves it
to this format. SARIF keeps the fingerprints with the line number.

## Versions

`version` goes up only when a reader of the previous version would misread the file.
New optional fields, rules and roles do not change it. A reader must:

- reject a `version` it does not know;
- ignore fields, rules and roles it does not know.
