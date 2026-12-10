# frozen_string_literal: true

require "open3"

module Runewarp
  # The Raspberry Pi OS root filesystem the armv7 smokes run in under QEMU. Raspberry Pi OS
  # ships no container image, so this extracts the root partition of the official Bullseye Lite
  # image, pinned by SHA-256, and imports it as a local linux/arm/v7 image. Bullseye carries
  # glibc 2.31, the release floor.
  #
  # The extraction runs in a helper container with debugfs, never a loop mount, so it needs no
  # host root and also works against a remote Docker host.
  module RaspiosRootfs
    module_function

    URL = "https://downloads.raspberrypi.com/raspios_oldstable_lite_armhf/images/raspios_oldstable_lite_armhf-2024-10-28/2024-10-22-raspios-bullseye-armhf-lite.img.xz"
    SHA256 = "45dd65d579ec2b106a1e3181032144406eab61df892fcd2da8d83382fa4f7e51"
    IMAGE = "runewarp-smoke/raspios:bullseye-2024-10-22"
    PLATFORM = "linux/arm/v7"
    EXTRACTOR_IMAGE = "debian:13"

    # Downloads and checks the image, then writes the root partition's files as a tar stream to
    # stdout. Everything else goes to stderr, since stdout is the stream.
    EXTRACT_SCRIPT = <<~SH
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq >&2
      apt-get install -y -qq --no-install-recommends ca-certificates curl xz-utils fdisk e2fsprogs >&2
      cd /tmp
      curl -fsSL "$RASPIOS_URL" -o rootfs.img.xz
      printf '%s  rootfs.img.xz\\n' "$RASPIOS_SHA256" | sha256sum -c - >&2
      xz -d rootfs.img.xz
      start="$(sfdisk -d rootfs.img | sed -n 's/.*start= *\\([0-9]*\\),.*type=83.*/\\1/p')"
      test -n "$start" || { echo 'no Linux root partition in the image' >&2; exit 1; }
      dd if=rootfs.img of=root.ext4 bs=512 skip="$start" status=none
      mkdir rootfs
      debugfs -R 'rdump / rootfs' root.ext4 >/dev/null 2>&1
      test -x rootfs/bin/sh || { echo 'the extracted root filesystem has no /bin/sh' >&2; exit 1; }
      tar -C rootfs -c .
    SH

    # Imports the root filesystem unless the local image already exists, and returns its name.
    def ensure!
      if Shell.successful?("docker", "image", "inspect", IMAGE)
        Core.note("Raspberry Pi OS root filesystem: reusing #{IMAGE}")
        return IMAGE
      end

      Core.section("Importing the Raspberry Pi OS root filesystem")
      Core.note("Image: #{URL}")
      Core.note("SHA-256: #{SHA256}")
      extract = [
        "docker", "run", "--rm", "-i", "-e", "RASPIOS_URL=#{URL}", "-e", "RASPIOS_SHA256=#{SHA256}",
        EXTRACTOR_IMAGE, "sh", "-euc", EXTRACT_SCRIPT, { err: $stderr }
      ]
      import = ["docker", "import", "--platform", PLATFORM, "-", IMAGE, { out: $stderr, err: $stderr }]
      statuses = Open3.pipeline(extract, import)
      unless statuses.all?(&:success?)
        # A failed extraction can still leave an image of whatever was streamed.
        Shell.capture!("docker", "image", "rm", "--force", IMAGE, allow_failure: true)
        Core.die("failed to import the Raspberry Pi OS root filesystem from #{URL}")
      end

      Core.success("imported #{IMAGE}")
      IMAGE
    end
  end
end
