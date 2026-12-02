#!/bin/sh
# Interop run: a spaces PDS against a syncer built on umbrae-core. It needs
# Docker. Run it from the workspace root:
#   sh scripts/interop.sh                   # the reference PDS (spaces beta)
#   PDS_IMPL=crates sh scripts/interop.sh   # atproto-pds (atproto-crates)
#   PDS_IMPL=alpha sh scripts/interop.sh    # the reference PDS's spaces alpha
#   PDS_IMPL=locus sh scripts/interop.sh    # Aurora-Locus
#   PDS_IMPL=published sh scripts/interop.sh  # the production PDS image
#
# PDS_IMPL=reference (the default) needs the image
# scripts/build-reference-pds.sh builds from bluesky-social/atproto, and
# PDS_IMPL=crates the one scripts/build-atproto-pds.sh builds, each at the
# commit pinned there. PDS_IMPL=alpha runs the published
# ghcr.io/bluesky-social/atproto:pds-spaces-alpha image; the harness checks
# it as the reference PDS, apart from where the alpha answers differently.
# PDS_IMPL=locus runs an Aurora-Locus image, aurora-locus:spaces-98c40bf
# unless LOCUS_IMAGE names another, set up unattended on first start; the
# harness checks it as the reference PDS, strictly, apart from where it
# answers differently. PDS_IMPL=published runs the production PDS image,
# ghcr.io/bluesky-social/pds:0.4 pinned to the digest below (its health
# check reports 0.4.6000, from @atproto/pds 0.6.0), with the reference
# PDS's settings and an empty data directory at /pds; the
# harness checks it as the reference PDS, strictly, apart from where it
# answers differently.
#
# Everything runs on a private Docker network with no host ports. The PDS
# resolves DIDs through a mock PLC directory inside the harness, never the
# public one. OAuth client metadata (for client attestations) is served over
# TLS by a static server, with a throwaway CA the PDS is told to trust.
# atproto-pds speaks plain HTTP only for a loopback URL, so the same server
# fronts it as pds.interop.test, over TLS and on plain port 3000. Containers,
# the network and the CA are removed afterwards; the PDS log is kept in
# interop-pds.log.
set -u

PDS_IMPL=${PDS_IMPL:-reference}
NET=umbrae-interop
PDS=umbrae-interop-pds
HARNESS=umbrae-interop-harness
CLIENT=umbrae-interop-client
IMAGE=
RUST=rust:1.90-bookworm
NGINX=nginx:1.27-alpine
# The PDS wants a hostname with at least two segments; it gets one as a
# network alias.
PDS_HOST=pds.interop.test
# The client host: OAuth client metadata and the stand-in apps. CLIENT_HOST
# names another, for a PDS that refuses a client_id under .test.
CLIENT_HOST=${CLIENT_HOST:-client.interop.test}
BACKEND=umbrae-interop-pds-backend
here=$(cd "$(dirname "$0")/.." && pwd)
case "$PDS_IMPL" in
reference)
	pin=$(sed -n 's/^PIN=//p' "$here/scripts/build-reference-pds.sh")
	IMAGE=atproto-reference:beta-$(printf '%.10s' "$pin")
	;;
alpha)
	IMAGE=ghcr.io/bluesky-social/atproto:pds-spaces-alpha
	;;
crates)
	pin=$(sed -n 's/^PIN=//p' "$here/scripts/build-atproto-pds.sh")
	IMAGE=atproto-pds:interop-$(printf '%.10s' "$pin")
	;;
locus)
	IMAGE=${LOCUS_IMAGE:-aurora-locus:spaces-98c40bf}
	;;
published)
	# ghcr.io/bluesky-social/pds:0.4 as of 2026-11-30.
	IMAGE=ghcr.io/bluesky-social/pds@sha256:56a265473c54e76aa69902f73a6ec6eb44d90b49a40526a725bcf69ec3e22f93
	;;
*)
	echo "PDS_IMPL must be reference, crates, alpha, locus or published"
	exit 2
	;;
esac
tmp=$(mktemp -d)
# Read by the harness for the host takedown scenario; this run only.
ADMIN_PW=$(openssl rand -hex 16)

cleanup() {
	# -v: Aurora-Locus keeps its data, master key included, in a volume.
	docker rm -fv "$PDS" "$HARNESS" "$CLIENT" >/dev/null 2>&1
	docker network rm "$NET" >/dev/null 2>&1
	return 0
}
cleanup

# A CA for this run only, and a certificate for the client host (and, for
# atproto-pds, the PDS host).
names="DNS:$CLIENT_HOST"
[ "$PDS_IMPL" = crates ] && names="$names,DNS:$PDS_HOST"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
	-keyout "$tmp/ca.key" -out "$tmp/ca.pem" -days 1 -subj "/CN=interop CA" 2>/dev/null || exit 1
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
	-keyout "$tmp/client.key" -out "$tmp/client.csr" -subj "/CN=$CLIENT_HOST" 2>/dev/null || exit 1
printf 'subjectAltName=%s\n' "$names" >"$tmp/ext"
openssl x509 -req -in "$tmp/client.csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" -CAcreateserial \
	-out "$tmp/client.pem" -days 1 -extfile "$tmp/ext" 2>/dev/null || exit 1
chmod 644 "$tmp/ca.pem" "$tmp/client.pem" "$tmp/client.key"
mkdir -m 755 "$tmp/client"
cat >"$tmp/nginx.conf" <<EOF
server {
	listen 443 ssl;
	server_name $CLIENT_HOST;
	ssl_certificate /certs/client.pem;
	ssl_certificate_key /certs/client.key;
	root /client;
	# Space notifications, to the harness. Resolved per request, as the
	# harness starts after this server does.
	resolver 127.0.0.11 valid=10s;
	set \$harness http://$HARNESS:2583;
	location /xrpc/ {
		proxy_pass \$harness;
	}
}
EOF
if [ "$PDS_IMPL" = crates ]; then
	cat >>"$tmp/nginx.conf" <<EOF
server {
	listen 443 ssl;
	listen 3000;
	server_name $PDS_HOST;
	ssl_certificate /certs/client.pem;
	ssl_certificate_key /certs/client.key;
	client_max_body_size 100m;
	resolver 127.0.0.11 valid=10s;
	set \$pds http://$BACKEND:4800;
	location / {
		proxy_pass \$pds;
		proxy_set_header Host $PDS_HOST;
		proxy_set_header X-Forwarded-Proto https;
		proxy_http_version 1.1;
		proxy_set_header Upgrade \$http_upgrade;
		proxy_set_header Connection "upgrade";
	}
}
EOF
fi

docker network create "$NET" >/dev/null || exit 1
if [ "$PDS_IMPL" = crates ]; then
	echo "== atproto-pds $IMAGE, built from $pin"
	front_alias="--network-alias $PDS_HOST"
elif [ "$PDS_IMPL" = locus ]; then
	echo "== Aurora-Locus $IMAGE $(docker image inspect --format '{{.Id}}' "$IMAGE")"
	front_alias=
elif [ "$PDS_IMPL" = published ]; then
	echo "== production PDS $IMAGE $(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$IMAGE")"
	front_alias=
else
	echo "== image $(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$IMAGE")"
	front_alias=
fi

# shellcheck disable=SC2086
docker run -d --name "$CLIENT" --network "$NET" --network-alias "$CLIENT_HOST" $front_alias \
	-v "$tmp/nginx.conf":/etc/nginx/conf.d/default.conf:ro \
	-v "$tmp/client.pem":/certs/client.pem:ro \
	-v "$tmp/client.key":/certs/client.key:ro \
	-v "$tmp/client":/client:ro \
	"$NGINX" >/dev/null || { cleanup; exit 1; }

if [ "$PDS_IMPL" = crates ]; then
	docker run -d --name "$PDS" --network "$NET" --network-alias "$BACKEND" \
		-v "$tmp/ca.pem":/interop-ca.pem:ro \
		-e SSL_CERT_FILE=/interop-ca.pem \
		-e PDS_SERVICE_DID="did:web:$PDS_HOST" \
		-e PDS_HOSTNAME="$PDS_HOST" \
		-e PDS_JWT_SECRET="$(openssl rand -hex 32)" \
		-e PDS_ADMIN_PASSWORD="$ADMIN_PW" \
		-e PDS_DID_PLC_URL="http://$HARNESS:2582" \
		-e PDS_INVITE_REQUIRED=false \
		-e PDS_SERVICE_HANDLE_DOMAINS=.test \
		-e PDS_RATE_LIMIT=0 \
		-e PDS_RATE_LIMIT_AUTH=0 \
		-e PDS_RATE_LIMIT_SPACE_WRITE_HOUR=0 \
		-e PDS_RATE_LIMIT_SPACE_WRITE_DAY=0 \
		-e PDS_RATE_LIMIT_NOTIFY_REPO_UPDATE_HOUR=0 \
		-e PDS_RATE_LIMIT_NOTIFY_REPO_UPDATE_DAY=0 \
		-e PDS_TRUSTED_PROXY_HOPS=1 \
		-e RUST_LOG=info \
		"$IMAGE" >/dev/null || { cleanup; exit 1; }
elif [ "$PDS_IMPL" = locus ]; then
	# Plain HTTP on port 3000; its master key is made in /data on first
	# start. PDS_DEV_MODE on a .test hostname turns off its default
	# crawlers and its SSRF protection, so it fetches client metadata from
	# the client host on this private network and never asks a relay.
	docker run -d --name "$PDS" --network "$NET" --network-alias "$PDS_HOST" \
		-v "$tmp/ca.pem":/certs/ca.pem:ro \
		-e SSL_CERT_FILE=/certs/ca.pem \
		-e LOCUS_SETUP_AUTO=true \
		-e LOCUS_SETUP_KEYS_BACKUP_ACKNOWLEDGED=true \
		-e LOCUS_SETUP_PROXY=other \
		-e PDS_HOSTNAME="$PDS_HOST" \
		-e PDS_SERVICE_HANDLE_DOMAINS=.test \
		-e PDS_DEV_MODE=true \
		-e PDS_INVITE_REQUIRED=false \
		-e PDS_RATE_LIMITS_ENABLED=false \
		-e PDS_DID_PLC_URL="http://$HARNESS:2582" \
		-e PDS_ADMIN_PASSWORD="$ADMIN_PW" \
		"$IMAGE" >/dev/null || { cleanup; exit 1; }
else
	# The production image has no data directory of its own (it expects
	# one mounted at /pds) and the PDS doesn't create it; this run gives it
	# an empty one.
	data=/app/data
	data_mount=
	if [ "$PDS_IMPL" = published ]; then
		data=/pds
		data_mount="--tmpfs /pds"
	fi
	# shellcheck disable=SC2086
	docker run -d --name "$PDS" --network "$NET" --network-alias "$PDS_HOST" $data_mount \
		-v "$tmp/ca.pem":/interop-ca.pem:ro \
		-e NODE_EXTRA_CA_CERTS=/interop-ca.pem \
		-e PDS_HOSTNAME="$PDS_HOST" \
		-e PDS_PORT=3000 \
		-e PDS_DATA_DIRECTORY="$data" \
		-e PDS_BLOBSTORE_DISK_LOCATION="$data/blocks" \
		-e PDS_DID_PLC_URL="http://$HARNESS:2582" \
		-e PDS_JWT_SECRET="$(openssl rand -hex 16)" \
		-e PDS_DPOP_SECRET="$(openssl rand -hex 32)" \
		-e PDS_ADMIN_PASSWORD="$ADMIN_PW" \
		-e PDS_PLC_ROTATION_KEY_K256_PRIVATE_KEY_HEX="$(openssl rand -hex 32)" \
		-e PDS_DEV_MODE=true \
		-e PDS_INVITE_REQUIRED=false \
		-e PDS_SERVICE_HANDLE_DOMAINS=.test \
		-e PDS_RATE_LIMITS_ENABLED=false \
		-e LOG_ENABLED=true \
		"$IMAGE" >/dev/null || { cleanup; exit 1; }
fi

echo "== harness ($PDS_IMPL)"
docker run --rm --name "$HARNESS" --network "$NET" \
	-v "$here":/w -w /w \
	-v umbrae-interop-cargo:/usr/local/cargo/registry \
	-v umbrae-interop-target:/w/target \
	-v "$tmp/client":/client \
	-e CLIENT_DIR=/client \
	-e PDS_URL="http://$PDS_HOST:3000" \
	-e PDS_IMPL="$PDS_IMPL" \
	-e ADMIN_PW="$ADMIN_PW" \
	-e CLIENT_HOST="$CLIENT_HOST" \
	"$RUST" cargo run --locked -q -p umbrae-interop
status=$?

docker logs "$PDS" >"$here/interop-pds.log" 2>&1
cleanup
# The harness wrote client metadata as root.
docker run --rm -v "$tmp":/t "$NGINX" rm -rf /t/client >/dev/null 2>&1
rm -rf "$tmp"
echo "== interop ($PDS_IMPL) exit $status (PDS log: interop-pds.log)"
exit $status
