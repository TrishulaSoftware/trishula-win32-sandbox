FROM python:3.12-slim-bookworm

LABEL org.opencontainers.image.title="Trishula Win32 Native Sandbox" \
      org.opencontainers.image.description="Sub-ms Win32 Job Object + Restricted Low-Integrity Token sandbox supervisor and Python harness." \
      org.opencontainers.image.url="https://trishulasoftware.github.io" \
      org.opencontainers.image.source="https://github.com/TrishulaSoftware/trishula-win32-sandbox" \
      org.opencontainers.image.vendor="Trishula Software" \
      org.opencontainers.image.authors="Cliff Finneyfrock" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends gcc-mingw-w64-x86-64 && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd -r sandboxer && useradd -r -g sandboxer sandboxer

COPY src/ ./src/
COPY tests/ ./tests/
COPY win32_sandbox_harness.py pyproject.toml README.md LICENSE SECURITY.md ./

RUN x86_64-w64-mingw32-gcc -O3 -Wall -Wextra -Werror src/trishula_native_sandbox.c -ladvapi32 -o /app/trishula_native_sandbox.exe && \
    python -m py_compile win32_sandbox_harness.py && \
    pip install --no-cache-dir . && \
    chown -R sandboxer:sandboxer /app

USER sandboxer

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["win32-sandbox-harness", "--version"]

ENTRYPOINT ["win32-sandbox-harness"]
CMD ["--help"]
