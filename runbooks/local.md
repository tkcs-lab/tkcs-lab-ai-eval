# Owner runbook • Task B on Dell and Studio

Use an independently reviewed checkout on Dell, private Bash terminal,
local Docker Engine, Git, Python 3.12, findmnt, sudo for a temporary mount
and existing SSH access to Studio. See [reproduction prerequisites](reproduction.md)
for fresh-host restoration. Do not start the personal OpenCode stack, pull
images or download models during the test. Run blocks in order in the same
shell. Stop on errors, unexpected access or mismatched identities. Cleanup
is at the end. Owner executed Local-B-1 with the adaptations documented
below; these revised blocks have not been executed end to end. This is a
repeat procedure, not authorization to run again.

## 1. Confirm identity before starting

**Decision for the owner.** The 64K pair in M1.9
(`suites/long-context/core/lc_policy.py` and LC v1 §2) is Qwen3.8 27B
Q4_K_M and Q8_0. Qwen3-Coder 30B appears in earlier screening, including
a 32K profile. There is no verified 64K Coder pair here. Proceed only if
you intend the recorded Qwen3.8 pair. Otherwise stop and identify the
intended tags and digests before any inference.

From the repo root supply your SSH alias, Studio LAN IPv4, Dell LAN IPv4
and existing Bifrost container name. Use only a trusted local network.
Use the existing native Ollama LaunchAgent (or the actual installed
supervisor) and existing Bifrost container with its original Studio connection.
Record what was running so you restore only what you changed. Use the actual
Studio LAN bind, not loopback unless the service really listens there.

The runner invokes `docker` directly as the ordinary user. If direct CLI
access fails and the owner already has sudo access, use a temporary private
wrapper instead of changing group membership or Docker socket permissions.
In the original evaluation terminal, before the next block:

```bash
# Only if ordinary docker info fails; never run the Python runner as root.
sudo -v
ORIGINAL_PATH=$PATH
EVAL_BIN=$(mktemp -d "$HOME/.local-eval-bin.XXXXXXXX")
printf '#!/bin/sh\nexec /usr/bin/sudo -n /usr/bin/docker "$@"\n' > "$EVAL_BIN/docker"
chmod 700 "$EVAL_BIN/docker"
export PATH="$EVAL_BIN:$PATH"
# Refresh this terminal's existing sudo authorization, not a global policy.
(while sleep 60; do sudo -n -v || exit; done) &
SUDO_KEEPALIVE_PID=$!
docker info >/dev/null
```

Keep this shell private and attended; stop if authentication expires.
The wrapper and keepalive are removed in section 7.

```bash
set -eu -o pipefail
set +x
umask 077
read -rp 'Studio SSH alias: ' MAC
read -rp 'Studio LAN IPv4: ' STUDIO_IP
read -rp 'Dell LAN IPv4: ' DELL_IP
docker ps -a --format '{{.Names}} {{.Image}} {{.Status}}'
read -rp 'Bifrost container name: ' EVAL_GATEWAY
export EVAL_GATEWAY
IMAGE=sha256:5f7468a88c9a598e736b6d4283a04d350a241020a28be416637c79811dfac08b
test -z "$(git status --porcelain)"
python3 --version
python3 scripts/check-public.py
bash scripts/test-offline.sh
docker version
docker info --format '{{json .SecurityOptions}}'
test "$(docker image inspect "$IMAGE" --format '{{.Id}}')" = "$IMAGE"
docker image inspect "$IMAGE" --format '{{json .Config}}' | python3 -c 'import json,sys; print("Declared volumes:",json.load(sys.stdin).get("Volumes"))'
docker image inspect "$IMAGE" --format '{{json .Config.Env}}' | python3 -c 'import json,sys; print([s.split("=")[0] for s in json.load(sys.stdin)])'
docker run --rm --pull=never --init --network none --tmpfs "/home/coder:size=128m,uid=$(id -u),gid=$(id -g)" --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user "$(id -u):$(id -g)" --memory 1g \
  --pids-limit 64 --cpus 1 --tmpfs /tmp:size=64m --entrypoint /bin/bash "$IMAGE" \
  -ec 'command -v timeout; command -v git; command -v python3; HOME=/home/coder timeout 20 opencode --version'
ssh "$MAC" 'pgrep -x ollama || true; sw_vers; sysctl hw.memsize'
OUT=$(mktemp -d "$HOME/local-eval.XXXXXXXX")
printf 'Keep private: %s\n' "$OUT"
git rev-parse HEAD > "$OUT/revision"
docker inspect "$EVAL_GATEWAY" --format '{{.Image}} {{.Config.Image}} {{.State.Status}}' | tee "$OUT/gateway-image"
```

Expect OpenCode 2.5.1, standard seccomp and AppArmor where supported,
no declared image volumes, baked credentials or personal configuration.
Verify trusted build provenance and environment names privately. A fresh
home masks personal state. Do not use a credential-bearing image.
Historical Bifrost/Ollama versions were 2.9.1/0.40.22. Record actual
versions. Confirm gateway prerequisites below before exposing the route.

## 2. Start only inference and check the physical models

If stopped, start the existing Studio service using its normal supervisor
with established LAN and local-only settings. On the evaluated Studio the
user service was `name.tkcs.ollama`; inspect it as the worker user and start
only if necessary using the owner's platform runbook. Confirm cloud disabled, one loaded model, parallelism
one, flash attention on, q8_0 KV, no other clients, no context overrides.
Keep Studio firewalled to trusted clients.

```bash
ssh "$MAC" 'launchctl print "gui/$(id -u)/name.tkcs.ollama" | grep -E "state =|OLLAMA_(HOST|NUM_PARALLEL|MAX_LOADED_MODELS|CONTEXT_LENGTH|FLASH_ATTENTION|KV_CACHE_TYPE|KEEP_ALIVE|NO_CLOUD)"' > "$OUT/ollama-service"
# If a different supervisor is used, record equivalent effective settings.
ssh "$MAC" "curl -fsS http://$STUDIO_IP:11434/api/version" | tee "$OUT/ollama-version"
ssh "$MAC" "curl -fsS http://$STUDIO_IP:11434/api/tags" | python3 -c '
import json,sys
sys.path.insert(0,"suites/long-context/core")
from lc_policy import MODELS
tags={m["name"]:m for m in json.load(sys.stdin)["models"]}
for k,(name,d) in MODELS.items():
    m=tags[name]
    q=m["details"]["quantization_level"]
    print(name,m["digest"],q)
    if m["digest"].removeprefix("sha256:") != d or q != {"q4":"Q4_K_M","q8":"Q8_0"}[k]:
        sys.exit("identity mismatch")
' | tee "$OUT/tags"
for tag in qwen3.8:eval64k qwen3.8:eval-q8-64k; do
  ssh "$MAC" "curl -fsS http://$STUDIO_IP:11434/api/show -d '{\"model\":\"$tag\"}'" |
    python3 -c 'import json,sys; print(json.load(sys.stdin).get("parameters"))'
done | tee "$OUT/parameters"
docker start "$EVAL_GATEWAY"
```

Check the two expected SHA-256 digests, in order, against the saved tags.

- Q4_K_M `qwen3.8:eval64k` · `d8e86c06dd75962a2119a900e4fa0acb476e551220106c94577525eaa70a7833`
- Q8_0 `qwen3.8:eval-q8-64k` · `b5d24ec467e23f1fc1203c86f05274092b5742a2920a079ceeee8bce13c15192`

Check num_ctx 65536 and effective allocation again via /api/ps during
inference. If Studio is still starting, wait for readiness before checks.

## 3. Restrict Bifrost first

The repository has an old Bearer route to /v1/chat/completions, no
deployed gateway policy. Inspect the installed admin UI privately.
[Virtual key documentation](https://docs.getbifrost.ai/features/governance/virtual-keys)
describes provider_configs, allowed_models, key_ids and client
enforce_auth_on_inference. Verify installed behavior, including API
authentication, rather than relying on current upstream defaults.

- Require virtual keys for inference. Create a temporary key restricted to
  one provider `ollama`, only its Studio backend key and allowed models
  `qwen3.8:eval64k`, `qwen3.8:eval-q8-64k`. Disable allow-all, other
  providers, fallback including request-specified fallback, aliases,
  rewrites, direct key or endpoint overrides, MCP, relay, retries and cache.
  Use common timeouts sufficient for the session. Check no anonymous,
  passthrough, logging/admin or other service access via this listener.
  Admin credentials stay separate. Do not weaken or reconfigure personal
  access to make this work.
- If shared policy cannot do this, use an isolated Bifrost instance.
  For the standard image with /app/data, use the same local image ID,
  new empty private state, loopback-only admin port and an operator
  supplied existing egress network restricted by host policy to Studio
  TCP 11434. Never copy the personal DB. Configure only Ollama with
  Studio's LAN address as backend in the UI, secure admin before attaching
  the agent network and apply the same key restrictions above. Skip the
  following block for shared Bifrost.

```bash
BF_IMAGE=$(docker inspect -f '{{.Image}}' "$EVAL_GATEWAY")
docker stop "$EVAL_GATEWAY"  # only if started here
read -rp 'Studio-only Docker egress network: ' STUDIO_NET
EVAL_GATEWAY=tkcs-eval-bifrost
docker run -d --pull=never --name "$EVAL_GATEWAY" --network "$STUDIO_NET" \
  -p 127.0.0.1:18080:8080 --memory 2g --cpus 2 --pids-limit 256 \
  --log-opt max-size=8m --log-opt max-file=2 --mount type=volume,dst=/app/data "$BF_IMAGE"
# Open http://127.0.0.1:18080 on Dell for initial admin and policy setup.
```

If restrictions cannot be confirmed, stop. Do not substitute direct
Ollama for a scored run. Save a private **redacted** note of effective
policy, timeout, sampler, version, backend, logging limits and unknowns.

## 4. Prepare the isolated network and bounded scratch space

```bash
NET=tkcs-task-b
docker network create --internal --driver bridge \
  --opt com.docker.network.bridge.gateway_mode_ipv4=isolated "$NET"
docker network connect --alias eval-gateway "$NET" "$EVAL_GATEWAY"
docker network inspect "$NET" --format '{{json .Containers}}'
export EVAL_TMP=$(mktemp -d /tmp/tkcs-task-b.XXXXXXXX)
sudo mount -t tmpfs -o "size=32m,nr_inodes=1024,nosuid,nodev,mode=0700,uid=$(id -u),gid=$(id -g)" tmpfs "$EVAL_TMP"
findmnt -M "$EVAL_TMP"
read -rsp 'Temporary evaluation virtual key: ' VK
printf '\n'
```

Only Bifrost should be present. Validate denials before any agent launch.
The probes use nonexistent model names and no real cloud credentials.
Check Bifrost logs for policy denials **before dispatch**, including for
any configured cloud provider. A network error or unknown model is
insufficient. In the actual run an unconfigured OpenAI provider returned
400 with a provider-configuration-not-found message. This establishes only
provider absence, not virtual-key denial. The conditional exception below
is allowed only after the owner independently confirms there are no other
cloud routes, fallback, relay or endpoint overrides; otherwise stop. Do not
relax authentication checks for any configured provider.

```bash
printf '%s\n' "$VK" | docker run --rm -i --pull=never --init --read-only \
  --network "$NET" --dns 127.0.0.1 --cap-drop ALL --security-opt no-new-privileges \
  --user "$(id -u):$(id -g)" --memory 512m --cpus 1 --pids-limit 64 \
  --entrypoint /usr/bin/timeout "$IMAGE" 60 python3 -I -B -c '
import http.client,json,os,socket,sys
key=sys.stdin.readline().strip()
if not key or os.getuid()==0 or os.path.exists("/var/run/docker.sock"): sys.exit("unsafe probe")
for host,port in [(sys.argv[1],22),(sys.argv[2],11434),("1.1.1.1",443)]:
    try: socket.create_connection((host,port),2)
    except OSError: continue
    sys.exit("unexpected connectivity")
for model,auth in [(None,False),(None,True),("ollama/qwen3.8:eval64k",False),
                   ("ollama/invalid-eval-denial",True),("openai/invalid-eval-denial",True)]:
    c=http.client.HTTPConnection("eval-gateway",8080,timeout=8)
    headers={"Content-Type":"application/json"}
    if auth: headers["Authorization"]="Bearer "+key
    if model:
        payload=dict(model=model,messages=[dict(role="user",content="OK")],max_tokens=1)
        c.request("POST","/v1/chat/completions",json.dumps(payload),headers)
    else: c.request("GET","/api/governance/virtual-keys",headers=headers)
    response=c.getresponse()
    status=response.status
    body=response.read(65536).decode("utf-8",errors="replace")
    print(model,auth,status)
    if status==400 and model=="openai/invalid-eval-denial" and auth and "failed to get config for provider openai: not found" in body:
        print("Provider absent only: owner must independently confirm no other cloud routes or overrides")
    elif status not in (401,403): sys.exit("policy not confirmed")
    c.close()
' "$DELL_IP" "$STUDIO_IP" | tee "$OUT/denials"
```

## 5. Smoke and measure

Each invocation prepares an independent Git repository mounted at
/workspace and new home, runs the existing image, removes it, compares
snapshots and writes private evidence. The only other bind is the
generated read-only profile with this disposable key. Treat even stderr
and events as sensitive. No production credentials. Use the same shell.

```bash
studio_sample() {
  ssh "$MAC" "date -u; sysctl vm.swapusage; vm_stat; pmset -g therm; curl -fsS http://$STUDIO_IP:11434/api/ps"
}
local_case() {
  local id=$1 rc=0
  shift
  test ! -e "$OUT/$id" || return 1
  studio_sample > "$OUT/$id.before"
  printf '%s\n' "$VK" | python3 -B suites/local/run.py "$@" "$OUT/$id" || rc=$?
  studio_sample > "$OUT/$id.after"
  python3 -m json.tool "$OUT/$id/result.json"
  return "$rc"
}
local_case smoke smoke q4 M --seconds 600
```

Confirm a small local generation, correct backend tag/digest and allocation
in Studio sample, no other destinations, prompt delivered intact, read,
write, shell with check.py exit 0 and OK in events, copy_matches and
only_copy_added true. Check actual event fields. A wrong model answer
is a recorded failure. Distinguish tool refusal from infrastructure failure.
Verify timeout cleanup with a very short unscored session. Keep the error.

```bash
local_case deadline smoke q4 M --seconds 1 || true
python3 -c 'import json,sys; sys.exit(json.load(open(sys.argv[1])).get("error")!="timeout")' "$OUT/deadline/result.json"
test -z "$(docker ps -aq --filter name=^/tkcs-task-b-)"
test -z "$(ls -A "$EVAL_TMP")"
cmp "$OUT/smoke/before.json" "$OUT/deadline/before.json"
```

## 6. Calibrate and compare

For each session record first **main** request prompt tokens from Bifrost
usage or existing OTel, per-request durations and any auxiliary calls,
errors, cache use, sampling differences or truncation. Cross-check CLI
step tokens. Count cached prompt input once. Do not sum turns. If only
a partial measure exists leave observed initial input unknown. Keep
the original result unchanged and add observations beside it.

```bash
record_case() {
  local id=$1 tokens notes
  read -rp 'Initial main prompt tokens (blank if unknown): ' tokens
  read -rp 'Source, request timings, backend, exceptions (no secrets): ' notes
  printf 'observed_initial_tokens=%s\nnotes=%s\n' "${tokens:-unknown}" "$notes" > "$OUT/$id/observations.txt"
}
M=100
H=335  # historical heavy calibration count; adjust only before freeze
local_case cal-M calibrate q4 M --records "$M"
record_case cal-M
```

Historical execution used M=160 and H=335 after unscored calibration.
For historical prompt reproduction use those counts; do not infer the token
bands from counts alone. For a new prospective comparison calibrate before
freezing, as below. The calibration instruction was ignored in all three
actual runs; treat them as unscored, not evidence of an obedient probe.

Target 20,000–24,000. If outside, change only archive count *before*
the pair. Example for a short prompt, adjust to measured need. Skip
if in range. Calibration prepends a short instruction to avoid solving
the task. Inspect actual prompt delivery including the late contract.

```bash
M=160
local_case cal-M2 calibrate q4 M --records "$M"
record_case cal-M2
```

Freeze count, revision, common sampling and gateway policy, idle hosts,
same model residency conditions (e.g. wait for idle unload before each;
verify /api/ps). To unload an idle evaluation tag manually, use the actual
endpoint and absolute binary path, e.g.
`ssh "$MAC" "OLLAMA_HOST=http://$STUDIO_IP:11434 /opt/homebrew/bin/ollama stop qwen3.8:eval64k"`.
Do not stop an active request. Retain the downloaded model artifacts.
Keep the 8,192 requested output cap, automatic compaction off and 3,600 seconds
per session. Check /api/ps and record memory/swap and thermal limits
during long requests too if available. Keep all results even if wrong.

```bash
readonly M
printf 'M %s records, 3600 seconds, Q4 then Q8\n' "$M" > "$OUT/freeze-M"
local_case M-q4 task q4 M --records "$M"
record_case M-q4
local_case M-q8 task q8 M --records "$M"
record_case M-q8
cmp "$OUT/M-q4/prompt.txt" "$OUT/M-q8/prompt.txt"
cmp "$OUT/M-q4/before.json" "$OUT/M-q8/before.json"
local_case cal-H calibrate q4 H --records "$H"
record_case cal-H
```

Target 42,000–45,000. If needed, adjust H and repeat **calibration
only** using a new ID as for medium (the actual run used H=335). Then freeze heavy.

```bash
readonly H
printf 'H %s records, 3600 seconds, Q4 then Q8\n' "$H" > "$OUT/freeze-H"
local_case H-q4 task q4 H --records "$H"
record_case H-q4
local_case H-q8 task q8 H --records "$H"
record_case H-q8
cmp "$OUT/H-q4/prompt.txt" "$OUT/H-q8/prompt.txt"
cmp "$OUT/H-q4/before.json" "$OUT/H-q8/before.json"
find "$OUT" -name result.json -print
```

For each run compare result.json (expected identity, tool outcomes, steps,
final, changes and checks) with observations.txt, Studio samples and logs.
The manual observation supersedes the null placeholder. Verify the SHA,
current run, setup vs test failure, exact causal references, unavailable
deployment and absence of invented claims. There is no workflow name in
this fixture. Compare semantic and strict outcomes separately. No matched
band claim if actual inputs unverified or outside range, settings differ
materially, or telemetry suggests truncation. No retries for bad answers.
A snapshot cannot rule out reverted edits. Public regression only.
Keep all files private, including partial results. Never run candidate
files on the host.

## 7. Cleanup and restore

If an error exits Bash, open a fresh shell. On interruption recover names with `docker ps -a`, `docker network inspect
tkcs-task-b` and `findmnt -t tmpfs` (use sudo explicitly in a fresh shell
if necessary). Reset variables to inspected exact names. Inspect any
remaining task container and remove only its exact name with `docker rm -f NAME`.
Retain private evidence (see reproduction.md) and revoke the temporary
virtual key in the Bifrost UI. Leave unrelated networks, mounts, models
and personal volumes alone.

```bash
unset VK
# Check that the selected gateway is the only remaining network member.
docker network inspect "$NET" --format '{{json .Containers}}'
test "$(docker network inspect "$NET" --format '{{range .Containers}}{{println .Name}}{{end}}')" = "$EVAL_GATEWAY"
docker network disconnect "$NET" "$EVAL_GATEWAY"
docker network rm "$NET"
# Stop on unexpected contents; do not discard evidence.
test "$(findmnt -n -M "$EVAL_TMP" -o FSTYPE)" = tmpfs
test -z "$(sudo find "$EVAL_TMP" -mindepth 1 -print -quit)"
sudo umount "$EVAL_TMP"
rmdir "$EVAL_TMP"
docker ps -a --filter name=tkcs-task-b
printf 'Private results retained at %s\n' "$OUT"
```

Only for the dedicated fallback, remove its temporary state after cleanup.
Do not execute the shared-gateway stop/inspect block for this removed container.

```bash
docker rm -fv tkcs-eval-bifrost
```

For the original stopped baseline, stop shared Bifrost if you started
it. Skip the shared stop if already stopped during fallback. Leave an
originally running Ollama service running; if you started it only for the
test, restore its state through its actual supervisor. Do not quit or start
a desktop app on a LaunchAgent-managed host.

```bash
docker stop "$EVAL_GATEWAY"
docker inspect "$EVAL_GATEWAY" --format 'OOMKilled={{.State.OOMKilled}} ExitCode={{.State.ExitCode}} Error={{.State.Error}}'
```

The actual stop reported 137 with OOMKilled=false and no Docker runtime
error, consistent with forced shutdown; check normal startup if needed.
Restore only gateway settings with known original values; the earlier
redacted evaluation settings record is not a pre-test backup.

To resume personal work instead, use the normal personal Compose
directory and existing service names, with the original configuration.
Start Studio first if needed. No evaluation network or key should remain.

```bash
read -rp 'Personal Compose directory: ' PERSONAL
(cd "$PERSONAL" && docker compose config --services)
read -rp 'Normal service names separated by spaces: ' -a SERVICES
test "${#SERVICES[@]}" -gt 0
(cd "$PERSONAL" && docker compose start "${SERVICES[@]}")
```

Finally remove the temporary wrapper if used, in the original shell only.
Confirm the job PID and wrapper path/content first; do not kill arbitrary
Bash or sleep processes. If the shell was lost, inspect the process tree
and exact directory rather than guessing.

```bash
if [[ -n "${SUDO_KEEPALIVE_PID:-}" ]]; then
  jobs -l
  ps -p "$SUDO_KEEPALIVE_PID" -o pid,ppid,user,etime,args
  read -rp 'Confirmed original sudo keepalive job? Type yes: ' CONFIRM
  test "$CONFIRM" = yes
  kill "$SUDO_KEEPALIVE_PID"
  unset SUDO_KEEPALIVE_PID
fi
if [[ -n "${EVAL_BIN:-}" ]]; then
  test "$(cat "$EVAL_BIN/docker")" = "$(printf '#!/bin/sh\nexec /usr/bin/sudo -n /usr/bin/docker \"$@\"\n')" || exit 1
  rm -- "$EVAL_BIN/docker"
  rmdir -- "$EVAL_BIN"
  export PATH="$ORIGINAL_PATH"
  unset EVAL_BIN ORIGINAL_PATH
  hash -r
fi
unset VK EVAL_TMP EVAL_GATEWAY
sudo -k
```

Check from a fresh terminal: original containers/volumes preserved, no
`tkcs-task-b` network/containers or tmpfs, no keepalive job, `type -a docker`
resolves the ordinary Docker CLI, original Studio state, evidence retained.
No general prune, volume deletion or model removal.
