#!/bin/sh
# Interop run: a spaces PDS against a syncer built on umbrae-core. It needs
# Docker. Run it from the workspace root:
#   sh scripts/interop.sh                   # the reference PDS (spaces beta)
#   PDS_IMPL=crates sh scripts/interop.sh   # atproto-pds (atproto-crates)
#   PDS_IMPL=alpha sh scripts/interop.sh    # the reference PDS's spaces alpha
#   PDS_IMPL=locus sh scripts/interop.sh    # Aurora-Locus
#   PDS_IMPL=published sh scripts/interop.sh  # the production PDS image
#   TWO_PDS=1 PDS_IMPL=reference PDS2_IMPL=crates sh scripts/interop.sh
#
# PDS_IMPL=reference (the default) needs the image
# scripts/build-reference-pds.sh builds from bluesky-social/atproto, and
# PDS_IMPL=crates the one scripts/build-atproto-pds.sh builds, each at the
# commit pinned there. PDS_IMPL=alpha runs the published
# ghcr.io/bluesky-social/atproto:pds-spaces-alpha image; the harness checks
# it as the reference PDS, apart from where the alpha answers differently.
# PDS_IMPL=locus runs an Aurora-Locus image, aurora-locus:spaces-9c35079
# unless LOCUS_IMAGE names another, set up unattended on first start; the
# harness checks it as the reference PDS, strictly, apart from where it
# answers differently. PDS_IMPL=published runs the production PDS image,
# ghcr.io/bluesky-social/pds:0.4 pinned to the digest below (its health
# check reports 0.4.6000, from @atproto/pds 0.6.0), with the reference
# PDS's settings and an empty data directory at /pds; the
# harness checks it as the reference PDS, strictly, apart from where it
# answers differently.
#
# TWO_PDS=1 runs a second PDS, pds2.interop.test, of the implementation
# PDS2_IMPL names (by default PDS_IMPL's), on the same network, mock PLC and
# CA, and runs the flows that need two hosts instead of the single-PDS ones:
# a cross-host group, a cross-host private account, and an account with
# spaces migrating from the first PDS to the second. Both PDSes then sit
# behind the TLS front end, as PDSes reach each other over HTTPS.
#
# APP_IMPL=locus (with PDS_IMPL=locus) is the app mode: Aurora-Locus is both
# the PDS and the Umbrae app, did:web:pds.interop.test#umbrae_app, and the
# harness is a client calling the app over XRPC (tools.umbrae.community.*,
# private.*, notification.*, space.putDelegations) through its PDS session
# with atproto-proxy, instead of the single-PDS flows. The image is
# aurora-locus:umbrae-715b500 unless LOCUS_IMAGE names another, run with
# LOCUS_UMBRAE_APP=true behind the TLS front end. The harness serves the
# AppView stub the app reads the public graph from
# (app.bsky.graph.getRelationships, did:web:CLIENT_HOST, at
# https://CLIENT_HOST), from a relationship table each scenario sets.
# Communities and members are set up with the node's admin CLI: the harness
# writes each command, one argument per line, as a request file in a
# directory shared with this script, which runs it with docker exec (only
# `umbrae ...` commands) and writes back its output and exit status.
#
#   APP_IMPL=locus PDS_IMPL=locus sh scripts/interop.sh
#
# INTEROP_PREFIX (default umbrae-interop) names everything a run makes in
# Docker: the network, the containers, and the harness's cargo volumes.
# Runs with different prefixes don't collide; their PDS logs are kept as
# interop-PREFIX-pds.log (interop-pds.log for the default). Hostnames such as
# pds.interop.test are network aliases inside each run's own network, so
# they stay as they are.
#
# Everything runs on a private Docker network with no host ports. The PDS
# resolves DIDs through a mock PLC directory inside the harness, never the
# public one. OAuth client metadata (for client attestations) is served over
# TLS by a static server, with a throwaway CA the PDS is told to trust.
# atproto-pds speaks plain HTTP only for a loopback URL, so the same server
# fronts it as pds.interop.test, over TLS and on plain port 3000. Containers,
# the network and the CA are removed afterwards; the PDS log is kept in
# interop-pds.log (and the second PDS's in interop-pds2.log).
set -u

PDS_IMPL=${PDS_IMPL:-reference}
TWO_PDS=${TWO_PDS:-0}
PDS2_IMPL=${PDS2_IMPL:-$PDS_IMPL}
APP_IMPL=${APP_IMPL:-}
INTEROP_PREFIX=${INTEROP_PREFIX:-umbrae-interop}
case "$INTEROP_PREFIX" in
'' | *[!a-z0-9_.-]* | [!a-z0-9]*)
	echo "INTEROP_PREFIX must be lowercase letters, digits, '_', '.' and '-', starting with a letter or digit"
	exit 2
	;;
esac
NET=$INTEROP_PREFIX
PDS=$INTEROP_PREFIX-pds
PDS2=$INTEROP_PREFIX-pds2
HARNESS=$INTEROP_PREFIX-harness
CLIENT=$INTEROP_PREFIX-client
CARGO_VOLUME=$INTEROP_PREFIX-cargo
TARGET_VOLUME=$INTEROP_PREFIX-target
# The PDS logs: interop-pds.log for the default prefix, and
# interop-PREFIX-pds.log otherwise.
if [ "$INTEROP_PREFIX" = umbrae-interop ]; then
	LOG_BASE=interop
else
	LOG_BASE=interop-$INTEROP_PREFIX
fi
RUST=rust:1.90-bookworm
NGINX=nginx:1.27-alpine
# The PDS wants a hostname with at least two segments; it gets one as a
# network alias.
PDS_HOST=pds.interop.test
PDS2_HOST=pds2.interop.test
# The client host: OAuth client metadata and the stand-in apps. CLIENT_HOST
# names another, for a PDS that refuses a client_id under .test.
CLIENT_HOST=${CLIENT_HOST:-client.interop.test}
BACKEND=$INTEROP_PREFIX-pds-backend
BACKEND2=$INTEROP_PREFIX-pds2-backend
here=$(cd "$(dirname "$0")/.." && pwd)

if [ -n "$APP_IMPL" ]; then
	if [ "$APP_IMPL" != locus ] || [ "$PDS_IMPL" != locus ] || [ "$TWO_PDS" = 1 ]; then
		echo "APP_IMPL must be locus, with PDS_IMPL=locus and without TWO_PDS"
		exit 2
	fi
fi

# The image for an implementation, or nothing for an unknown one.
image_of() {
	case "$1" in
	reference)
		printf 'atproto-reference:beta-%.10s\n' "$(sed -n 's/^PIN=//p' "$here/scripts/build-reference-pds.sh")"
		;;
	alpha)
		echo ghcr.io/bluesky-social/atproto:pds-spaces-alpha
		;;
	crates)
		printf 'atproto-pds:interop-%.10s\n' "$(sed -n 's/^PIN=//p' "$here/scripts/build-atproto-pds.sh")"
		;;
	locus)
		if [ -n "$APP_IMPL" ]; then
			echo "${LOCUS_IMAGE:-aurora-locus:umbrae-715b500}"
		else
			echo "${LOCUS_IMAGE:-aurora-locus:spaces-9c35079}"
		fi
		;;
	published)
		# ghcr.io/bluesky-social/pds:0.4 as of 2026-11-30.
		echo ghcr.io/bluesky-social/pds@sha256:56a265473c54e76aa69902f73a6ec6eb44d90b49a40526a725bcf69ec3e22f93
		;;
	esac
}

IMAGE=$(image_of "$PDS_IMPL")
if [ -z "$IMAGE" ]; then
	echo "PDS_IMPL must be reference, crates, alpha, locus or published"
	exit 2
fi
IMAGE2=
if [ "$TWO_PDS" = 1 ]; then
	IMAGE2=$(image_of "$PDS2_IMPL")
	if [ -z "$IMAGE2" ]; then
		echo "PDS2_IMPL must be reference, crates, alpha, locus or published"
		exit 2
	fi
fi

# Whether a PDS of implementation $1 sits behind the TLS front end: always
# with two PDSes, atproto-pds always, and in the app mode, where the app's
# did:web document and client metadata are fetched over HTTPS.
fronted() {
	[ "$TWO_PDS" = 1 ] || [ "$1" = crates ] || [ -n "$APP_IMPL" ]
}

tmp=$(mktemp -d)
# Read by the harness for the host takedown scenario; this run only.
ADMIN_PW=$(openssl rand -hex 16)
admin_pid=

cleanup() {
	[ -n "$admin_pid" ] && kill "$admin_pid" >/dev/null 2>&1
	# -v: Aurora-Locus keeps its data, master key included, in a volume.
	docker rm -fv "$PDS" "$PDS2" "$HARNESS" "$CLIENT" >/dev/null 2>&1
	docker network rm "$NET" >/dev/null 2>&1
	return 0
}
cleanup

# The app mode's admin channel: the harness drops numbered request files,
# one argument per line, in $tmp/ctl; each runs as `aurora-locus ARGS` in
# the PDS container (only `umbrae ...`), its output goes to N.out and then
# its exit status to N.status.
admin_loop() {
	while [ -d "$tmp/ctl" ]; do
		for req in "$tmp"/ctl/*.req; do
			[ -e "$req" ] || continue
			id=${req%.req}
			set --
			while IFS= read -r arg; do
				set -- "$@" "$arg"
			done <"$req"
			rm -f "$req"
			if [ "${1:-}" = umbrae ]; then
				docker exec "$PDS" aurora-locus "$@" >"$id.out" 2>&1
				st=$?
			else
				echo "refused: only umbrae commands" >"$id.out"
				st=2
			fi
			echo "$st" >"$id.st"
			mv "$id.st" "$id.status"
		done
		sleep 0.2
	done
}

# A CA for this run only, and a certificate for the client host (and, for
# a PDS behind the front end, the PDS host).
names="DNS:$CLIENT_HOST"
fronted "$PDS_IMPL" && names="$names,DNS:$PDS_HOST"
[ "$TWO_PDS" = 1 ] && names="$names,DNS:$PDS2_HOST"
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

# The front end's server for a PDS: $1 its host, $2 its backend alias, $3
# the backend's port.
front() {
	cat >>"$tmp/nginx.conf" <<EOF
server {
	listen 443 ssl;
	listen 3000;
	server_name $1;
	ssl_certificate /certs/client.pem;
	ssl_certificate_key /certs/client.key;
	client_max_body_size 100m;
	resolver 127.0.0.11 valid=10s;
	set \$pds http://$2:$3;
	location / {
		proxy_pass \$pds;
		proxy_set_header Host $1;
		proxy_set_header X-Forwarded-Proto https;
		proxy_http_version 1.1;
		proxy_set_header Upgrade \$http_upgrade;
		proxy_set_header Connection "upgrade";
	}
}
EOF
}

# atproto-pds listens on 4800, the others on 3000.
port_of() {
	if [ "$1" = crates ]; then echo 4800; else echo 3000; fi
}

front_alias=
if fronted "$PDS_IMPL"; then
	front "$PDS_HOST" "$BACKEND" "$(port_of "$PDS_IMPL")"
	front_alias="--network-alias $PDS_HOST"
fi
if [ "$TWO_PDS" = 1 ]; then
	front "$PDS2_HOST" "$BACKEND2" "$(port_of "$PDS2_IMPL")"
	front_alias="$front_alias --network-alias $PDS2_HOST"
fi

# The banner for a PDS: $1 its implementation, $2 its image.
describe() {
	case "$1" in
	crates)
		echo "== atproto-pds $2, built from $(sed -n 's/^PIN=//p' "$here/scripts/build-atproto-pds.sh")"
		;;
	locus)
		echo "== Aurora-Locus $2 $(docker image inspect --format '{{.Id}}' "$2")"
		;;
	published)
		echo "== production PDS $2 $(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$2")"
		;;
	*)
		echo "== image $(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$2")"
		;;
	esac
}

docker network create "$NET" >/dev/null || exit 1
describe "$PDS_IMPL" "$IMAGE"
[ "$TWO_PDS" = 1 ] && describe "$PDS2_IMPL" "$IMAGE2" | sed 's/^== /== second PDS: /'

# shellcheck disable=SC2086
docker run -d --name "$CLIENT" --network "$NET" --network-alias "$CLIENT_HOST" $front_alias \
	-v "$tmp/nginx.conf":/etc/nginx/conf.d/default.conf:ro \
	-v "$tmp/client.pem":/certs/client.pem:ro \
	-v "$tmp/client.key":/certs/client.key:ro \
	-v "$tmp/client":/client:ro \
	"$NGINX" >/dev/null || { cleanup; exit 1; }

# Start a PDS: $1 the container, $2 the implementation, $3 the image, $4 its
# host, $5 its backend alias (used when it's behind the front end).
run_pds() {
	name=$1 impl=$2 image=$3 host=$4 backend=$5
	if fronted "$impl"; then
		net_alias=$backend
	else
		net_alias=$host
	fi
	if [ "$impl" = crates ]; then
		docker run -d --name "$name" --network "$NET" --network-alias "$net_alias" \
			-v "$tmp/ca.pem":/interop-ca.pem:ro \
			-e SSL_CERT_FILE=/interop-ca.pem \
			-e PDS_SERVICE_DID="did:web:$host" \
			-e PDS_HOSTNAME="$host" \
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
			"$image" >/dev/null
	elif [ "$impl" = locus ]; then
		# Plain HTTP on port 3000; its master key is made in /data on first
		# start. PDS_DEV_MODE on a .test hostname turns off its SSRF
		# protection, so it fetches client metadata from the client host on
		# this private network. Its crawlers default to https://bsky.network
		# even then, so PDS_CRAWLERS empties the list: it never asks a relay.
		# In the app mode the Umbrae app is on, and reads the public graph
		# from the harness's AppView stub, behind the TLS front end.
		app_env=
		if [ -n "$APP_IMPL" ]; then
			app_env="-e LOCUS_UMBRAE_APP=true -e PDS_BSKY_APP_VIEW_URL=https://$CLIENT_HOST -e PDS_BSKY_APP_VIEW_DID=did:web:$CLIENT_HOST"
		fi
		# shellcheck disable=SC2086
		docker run -d --name "$name" --network "$NET" --network-alias "$net_alias" $app_env \
			-v "$tmp/ca.pem":/certs/ca.pem:ro \
			-e SSL_CERT_FILE=/certs/ca.pem \
			-e LOCUS_SETUP_AUTO=true \
			-e LOCUS_SETUP_KEYS_BACKUP_ACKNOWLEDGED=true \
			-e LOCUS_SETUP_PROXY=other \
			-e PDS_HOSTNAME="$host" \
			-e PDS_SERVICE_HANDLE_DOMAINS=.test \
			-e PDS_DEV_MODE=true \
			-e PDS_CRAWLERS= \
			-e PDS_INVITE_REQUIRED=false \
			-e PDS_RATE_LIMITS_ENABLED=false \
			-e PDS_DID_PLC_URL="http://$HARNESS:2582" \
			-e PDS_ADMIN_PASSWORD="$ADMIN_PW" \
			"$image" >/dev/null
	else
		# The production image has no data directory of its own (it expects
		# one mounted at /pds) and the PDS doesn't create it; this run gives it
		# an empty one.
		data=/app/data
		data_mount=
		if [ "$impl" = published ]; then
			data=/pds
			data_mount="--tmpfs /pds"
		fi
		# shellcheck disable=SC2086
		docker run -d --name "$name" --network "$NET" --network-alias "$net_alias" $data_mount \
			-v "$tmp/ca.pem":/interop-ca.pem:ro \
			-e NODE_EXTRA_CA_CERTS=/interop-ca.pem \
			-e PDS_HOSTNAME="$host" \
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
			"$image" >/dev/null
	fi
}

run_pds "$PDS" "$PDS_IMPL" "$IMAGE" "$PDS_HOST" "$BACKEND" || { cleanup; exit 1; }
two_env=
which=$PDS_IMPL
if [ "$TWO_PDS" = 1 ]; then
	run_pds "$PDS2" "$PDS2_IMPL" "$IMAGE2" "$PDS2_HOST" "$BACKEND2" || { cleanup; exit 1; }
	two_env="-e TWO_PDS=1 -e PDS2_IMPL=$PDS2_IMPL -e PDS2_URL=http://$PDS2_HOST:3000"
	which="$PDS_IMPL + $PDS2_IMPL"
fi

app_env=
if [ -n "$APP_IMPL" ]; then
	mkdir -m 777 "$tmp/ctl"
	admin_loop &
	admin_pid=$!
	app_env="-e APP_IMPL=$APP_IMPL -e APP_REF=did:web:$PDS_HOST#umbrae_app -e ADMIN_DIR=/ctl -v $tmp/ctl:/ctl"
	which="$which, app $APP_IMPL"
fi

echo "== harness ($which)"
# shellcheck disable=SC2086
docker run --rm --name "$HARNESS" --network "$NET" \
	-v "$here":/w -w /w \
	-v "$CARGO_VOLUME":/usr/local/cargo/registry \
	-v "$TARGET_VOLUME":/w/target \
	-v "$tmp/client":/client \
	-e CLIENT_DIR=/client \
	-e PDS_URL="http://$PDS_HOST:3000" \
	-e PDS_IMPL="$PDS_IMPL" \
	-e ADMIN_PW="$ADMIN_PW" \
	-e CLIENT_HOST="$CLIENT_HOST" \
	$two_env $app_env \
	"$RUST" cargo run --locked -q -p umbrae-interop
status=$?

docker logs "$PDS" >"$here/$LOG_BASE-pds.log" 2>&1
logs="$LOG_BASE-pds.log"
if [ "$TWO_PDS" = 1 ]; then
	docker logs "$PDS2" >"$here/$LOG_BASE-pds2.log" 2>&1
	logs="$LOG_BASE-pds.log, $LOG_BASE-pds2.log"
fi
cleanup
# The harness wrote client metadata (and admin requests) as root.
docker run --rm -v "$tmp":/t "$NGINX" rm -rf /t/client /t/ctl >/dev/null 2>&1
rm -rf "$tmp"
echo "== interop ($which) exit $status (PDS log: $logs)"
exit $status
