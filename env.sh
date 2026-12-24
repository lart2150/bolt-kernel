# Sourced by prepare.sh / kbuild.sh: pick the toolchain flavour for this host (docker/Dockerfile).
#   x86_64: cross gcc-4.8-arm-linux-gnueabihf 4.8.3  -> tivo-kbuild:4.8.3-amd64
#   armv7l: native gcc-4.8 4.8.3 (Pi booted 32-bit)  -> tivo-kbuild:4.8.3-armhf
case "$(uname -m)" in
  x86_64)        UARCH=amd64; CROSS_COMPILE=arm-linux-gnueabihf- ;;
  armv7l|armv8l) UARCH=armhf; CROSS_COMPILE= ;;
  *) echo "unsupported build host: $(uname -m) (need x86_64 or armv7l)"; exit 1 ;;
esac
IMAGE=${IMAGE:-tivo-kbuild:4.8.3-$UARCH}
if [ -z "$DOCKER" ]; then docker info >/dev/null 2>&1 && DOCKER=docker || DOCKER="sudo docker"; fi
KTREE=stblinux/linux
# Identifies a prepared tree: host arch, toolchain image, and every file that shapes the tree. Run from the repo root.
# Fails (prints nothing) if the image doesn't exist yet.
tree_stamp() {
  local img
  img=$($DOCKER image inspect -f '{{.Id}}' "$IMAGE" 2>/dev/null) || return 1
  echo "$(uname -m) $img $(cat prepare.sh config/bolt_fragment.config patches/*.patch symvers/Module.symvers.device | sha256sum | cut -d' ' -f1)"
}
