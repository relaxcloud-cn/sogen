# syntax=docker/dockerfile:1.7
# Headless Linux container image for Sogen (GPL-2.0).
# Builds only the CLI analyzer + Unicorn CPU backend (supports x86, x86_64, and
# ARM64 Windows PE guests on both linux/amd64 and linux/arm64 hosts) without
# SDL3, Steam, Rust/Icicle, or GUI dependencies.

ARG BASE_IMAGE=ubuntu:24.04

FROM ${BASE_IMAGE} AS build

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    cmake \
    ninja-build \
    gcc-14 \
    g++-14 \
    pkg-config \
    python3 \
    git \
    file \
 && update-alternatives --install /usr/bin/cc cc /usr/bin/gcc-14 100 \
 && update-alternatives --install /usr/bin/c++ c++ /usr/bin/g++-14 100 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . /src

ARG SOGEN_BUILD_ID=headless

# Note: SOGEN_ENABLE_AVX2=OFF keeps linux/amd64 binaries portable across hosts
# without AVX2; SOGEN_ENABLE_SECCOMP=OFF keeps the runtime strictly user-mode
# under --cap-drop=ALL containers.
RUN cmake -S /src -B /build -G Ninja \
      -DCMAKE_BUILD_TYPE=Release \
      -DSOGEN_BUILD_ID="${SOGEN_BUILD_ID}" \
      -DSOGEN_ENABLE_SDL3=OFF \
      -DSOGEN_ENABLE_AAUDIO=OFF \
      -DSOGEN_ENABLE_RUST_CODE=OFF \
      -DSOGEN_ENABLE_UMI_BACKEND=OFF \
      -DSOGEN_ENABLE_STEAM=OFF \
      -DSOGEN_ENABLE_SECCOMP=OFF \
      -DSOGEN_ENABLE_AVX2=OFF \
      -DSOGEN_ENABLE_SCCACHE=OFF \
      -DSOGEN_BUILD_TOOLS=ON \
 && cmake --build /build --target analyzer unicorn-emulator -j "$(nproc)" \
 && install -d -m 0755 /out/sogen \
 && install -m 0755 /build/artifacts/analyzer /out/sogen/analyzer \
 && install -m 0755 /build/artifacts/libunicorn-emulator.so /out/sogen/libunicorn-emulator.so

FROM ${BASE_IMAGE}

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libstdc++6 \
    libgcc-s1 \
 && rm -rf /var/lib/apt/lists/* \
 && (getent group 10001 >/dev/null || groupadd --gid 10001 sogen) \
 && (id -u 10001 >/dev/null 2>&1 || useradd --uid 10001 --gid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin sogen) \
 && install -d -m 0755 /opt/sogen

COPY --from=build /out/sogen/analyzer /opt/sogen/analyzer
COPY --from=build /out/sogen/libunicorn-emulator.so /opt/sogen/libunicorn-emulator.so

# Verify zero missing dynamic library links at build time.
RUN if LD_LIBRARY_PATH=/opt/sogen ldd /opt/sogen/analyzer /opt/sogen/libunicorn-emulator.so | grep -F "not found"; then exit 1; fi

ENV LD_LIBRARY_PATH=/opt/sogen \
    PATH="/opt/sogen:${PATH}"

LABEL org.opencontainers.image.title="sogen-headless" \
      org.opencontainers.image.description="Headless Sogen Windows user-mode emulator (analyzer + Unicorn backend)" \
      org.opencontainers.image.source="https://github.com/relaxcloud-cn/sogen" \
      org.opencontainers.image.licenses="GPL-2.0-only"

WORKDIR /opt/sogen
USER 10001:10001
ENTRYPOINT ["/opt/sogen/analyzer"]
