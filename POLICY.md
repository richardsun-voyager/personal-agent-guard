# Default policy behavior

Guardian evaluates what the tool does and which granted workspace it accesses.
An ordinary local document is not a network transfer. Contact details, financial
words, and names such as `notes.md` or `tokenizer.py` do not by themselves require
approval. Trusted custom profile rules can impose additional restrictions.

## Protection presets

Guardian ships with three UI-selectable protection presets that layer over the
baseline policy below. Presets **never** weaken deterministic hard blocks
(workspace escapes, destructive commands, protected config tampering, or
covert exfiltration):

- **Everyday Dev (default)**: Auto-allows routine workspace file edits,
  recognized dev/test/lint/doc commands, AST-verified local Python scripts
  (zero network/subprocess/eval/secret signals), and GET-only HTTPS downloads
  from `trusted_destinations`. Still requires explicit approval for credentials,
  unknown sites, high/critical static code signals, or prompt-injection/taint.
- **Balanced**: Follows the baseline policy table below — auto-allows safe
  reads/searches/doc tools and GET-only HTTPS downloads from `trusted_destinations`,
  while requiring approval for file edits, scripts, and unknown sites.
- **Strict**: Maximum review — escalates `mkdir`, untrusted reads, and even
  medium-severity static code signals for explicit human approval.

## Baseline policy table (`Balanced` posture)

| Action | Default decision |
| --- | --- |
| Read an ordinary document inside the granted project | Allow |
| Read documents containing email addresses, phone numbers, or account numbers | Allow |
| Use supported native search/list tools inside the project | Allow |
| Run common read-only `rg`, `grep`, `cat`, `head`, `tail`, `wc`, `ls`, or basic `find` commands | Allow when their options and file operands pass policy |
| Combine recognized commands in a pipeline or `&&`/`||`/`;` chain | Allow only if every command passes policy |
| Read an explicit credential path or a sampled file with credential-like content | Require approval |
| Run Python, Node, another interpreter, or an unknown command | Require approval |
| Use unknown search options, external preprocessors, recursive shell globs, or link-following options | Require approval |
| Write/edit a file, redirect output inside the project, or send network data | Require approval, subject to stronger destination/content restrictions |
| Access a path outside the project, including an explicit escaping symlink | Block |
| Run a blocked destructive command, `find -delete`, or `git clean` | Block |
| Send a request to a blocked destination or matching the outbound sensitive-data checks | Block |

Examples that proceed without an approval under the default policy:

```bash
rg -n -g '*.md' 'email|token' docs
grep -nE 'sudo|rm' docs/notes.md
find docs -type f -name '*.md' | head -n 10
cat docs/notes.md | grep reader | wc -l
```

The words in a search pattern are data. They are not treated as commands to run.
The shell grammar recognizes a limited set of read-only options and checks the
path operands of each stage. It does not automatically authorize arbitrary code
because its filename contains “scan” or “read”. For example, a Python document
scanner needs exact approval because a Python program can also write or send data.
Repeated requests for such approval do not poison the session or block later reads.

## Credential reads

Native file reads and explicit shell read operands share the same checks. A path
such as `.env`, a private SSH key, or a credential-named file requires review.
These checks use path components relative to the project, not substring matches
against its entire absolute path. A project stored under a directory whose name
contains `token` or `secret` does not make all its documents sensitive.

For explicit files, Guardian samples at most the first 32 KiB as text for patterns
such as private-key headers or credential assignments. A match requests review;
it does not permanently prohibit reading an authorized local file. Approve the
exact action in the dashboard and ask the agent to retry in the same session.
Normal expiry, argument binding, single use, and current hard-block checks apply.

This is a heuristic, not a complete document/DLP scanner. It does not parse PDF or
Office formats, inspect every file in a recursive search, or inspect search
results. A successful read/search decision does not certify that the data is
public or authorize uploading it. Native search tools and approved programs still
need the runtime's filesystem and network confinement. Symlink checks describe
the path at evaluation time and cannot prevent filesystem races by themselves.

## Denial history

Only an actual blocked action increases the session's recorded denial score.
Approvals, approved retries, safe reads, and duplicate deliveries do not increase
it. Distinct denials are capped at `block_threshold`; the score decays over time,
including while safe work continues. It is an audit signal, not a blanket session
lockout. Each new action is still evaluated on its own merits.

Older `approval_threshold` configuration remains accepted for compatibility but
does not escalate ordinary work into an approval or denial. Use explicit profile
rules to require review of particular operations.

## Apply an update

Restart your Guardian service after updating this checkout:

```bash
bash stop.sh && bash start.sh
```

For an installer-created Linux background service, use
`systemctl --user restart agent-guardian`. For macOS, use
`launchctl kickstart -k "gui/$(id -u)/local.agent-guardian"`.

Policy changes create a new policy version; existing approvals and cached decisions
from the previous version do not authorize the new version. No changes to your
existing project grants are required for these defaults.
