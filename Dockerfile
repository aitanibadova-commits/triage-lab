# syntax=docker/dockerfile:1
# Stage 1: build the three analysis tools as static binaries from tagged releases.
FROM ubuntu:24.04 AS tools
ARG X64DIS_REF=v1.1.0
ARG X64EMU_REF=v1.1.0
ARG FILESCOPE_REF=v1.0.0
ARG RULES_REF=main
RUN apt-get update \
 && apt-get install -y --no-install-recommends g++ cmake make git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN git clone --depth 1 --branch "$X64DIS_REF" https://github.com/aitanibadova-commits/x64dis.git \
 && git clone --depth 1 --branch "$X64EMU_REF" https://github.com/aitanibadova-commits/x64emu.git \
 && git clone --depth 1 --branch "$FILESCOPE_REF" https://github.com/aitanibadova-commits/filescope.git \
 && git clone --depth 1 --branch "$RULES_REF" https://github.com/aitanibadova-commits/detection-rules.git
RUN set -e; for p in x64dis x64emu filescope; do \
      cmake -S "$p" -B "build/$p" -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXE_LINKER_FLAGS=-static \
            -DFETCHCONTENT_SOURCE_DIR_X64DIS=/src/x64dis; \
      cmake --build "build/$p" -j"$(nproc)" --target "$p-cli"; \
      install -m 0755 "build/$p/$p" /usr/local/bin/; \
    done

# Stage 2: the service. No compilers, no shell tools beyond the base image, non-root user.
FROM python:3.13-slim
COPY --from=tools /usr/local/bin/x64dis /usr/local/bin/x64emu /usr/local/bin/filescope /usr/local/bin/
COPY --from=tools /src/detection-rules/yara /usr/share/triage/yara
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY triage ./triage
RUN pip install --no-cache-dir ".[web,yara]" \
 && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin triage \
 && mkdir -p /data && chown triage /data
USER triage
ENV TRIAGE_DATA=/data TRIAGE_YARA_RULES=/usr/share/triage/yara TRIAGE_HOST=0.0.0.0 TRIAGE_PORT=8000 PYTHONDONTWRITEBYTECODE=1
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request,sys; sys.exit(urllib.request.urlopen('http://127.0.0.1:8000/healthz').status != 200)"
CMD ["triage-web"]
