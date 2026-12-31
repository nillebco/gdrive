#!/bin/bash
# Build the gdrive token server (python/Dockerfile) from the current checkout and ship it
# to the Hetzner VPS, swapping the Quadlet with a health check and rollback.
#
#   scripts/deploy-image.sh            # bump the deployed patch version
#   scripts/deploy-image.sh 0.2.19     # explicit version
#
# Env: GDRIVE_SSH (default devops@5.75.157.38), GDRIVE_SSH_KEY (default ~/.ssh/tf_hetzner)
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
SSH_HOST=${GDRIVE_SSH:-devops@5.75.157.38}
SSH_KEY=${GDRIVE_SSH_KEY:-$HOME/.ssh/tf_hetzner}
PORT=8080
BASE_IMAGE=python:3.14-alpine
QUADLET='~/.config/containers/systemd/gdrive.container'

log() { echo "[$(date '+%F %T')] $*"; }
remote() { ssh -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=20 -i "$SSH_KEY" "$SSH_HOST" "$@"; }
remote_copy() { scp -q -o IdentitiesOnly=yes -o BatchMode=yes -i "$SSH_KEY" "$1" "$SSH_HOST:$2"; }

docker info >/dev/null 2>&1 || { log "starting colima"; colima start >/dev/null; }

deployed=$(remote "sed -n 's/^Image=//p' $QUADLET")
if [[ -n ${1:-} ]]; then
    v=$1
else
    v=${deployed##*:}
    v="${v%.*}.$(( ${v##*.} + 1 ))"
fi
image=docker.io/nillebco/gdrive:$v
[[ "$deployed" == "$image" ]] && { log "already deployed ($image)"; exit 0; }

cd "$REPO"
git diff --quiet && git diff --cached --quiet || { log "uncommitted tracked changes; commit first"; exit 1; }

docker pull -q "$BASE_IMAGE" >/dev/null
base=$(docker image inspect "$BASE_IMAGE" --format '{{index .RepoDigests 0}}')

log "building $image from $(git rev-parse --short HEAD)"
docker build -q --pull -f python/Dockerfile --build-arg PORT=$PORT \
    --label "org.opencontainers.image.ref.name=gdrive:$v" \
    --label "org.nillebco.base=$base" -t "$image" . >/dev/null

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
docker save "$image" | gzip >"$work/gdrive.tar.gz"
remote_copy "$work/gdrive.tar.gz" apps/gdrive.tar.gz
remote "gunzip -c ~/apps/gdrive.tar.gz | podman load -q >/dev/null"
log "shipped $image"

serves_health() { curl -fsS -m 5 "https://connect.nilleb.com/health" >/dev/null; }

remote "set -e
    podman logs gdrive > ~/apps/gdrive-${deployed##*:}-pre.log 2>&1 || true
    cp $QUADLET $QUADLET.previous
    sed -i 's#^Image=.*#Image=$image#' $QUADLET
    systemctl --user daemon-reload && systemctl --user restart gdrive"
if for i in $(seq 60); do serves_health && break; sleep 1; done; serves_health; then
    log "deployed $image (was $deployed)"
    remote "podman images --format '{{.Repository}}:{{.Tag}}' docker.io/nillebco/gdrive | grep -vxF -e $image -e $deployed | xargs -r podman rmi" >/dev/null 2>&1 || true
else
    log "health check failed, rolling back to $deployed"
    remote "podman logs --tail 30 gdrive; cp $QUADLET.previous $QUADLET; systemctl --user daemon-reload && systemctl --user restart gdrive"
    exit 1
fi
