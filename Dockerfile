# VNetHawk container image.
#
# Two stages: the first builds a wheel from the source, the second installs only that
# wheel on a clean base. No compiler, no source tree, no git history in the final image.
#
# The base is pinned by digest, not just by tag: `python:3.12-slim` moves every time
# Debian or CPython ships a patch, and a tag can be repointed. Dependabot opens a PR
# when the digest changes, so updates arrive as reviewed commits instead of silently.
#
# Run it (token piped in, nothing from ~/.azure mounted, root filesystem read-only):
#
#   az account get-access-token --resource https://management.azure.com/ --query accessToken -o tsv \
#     | docker run -i --rm --read-only -v "$PWD/vnethawk-out:/out" vnethawk scan --auth stdin --out /out

ARG PYTHON_IMAGE=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

FROM ${PYTHON_IMAGE} AS build
WORKDIR /src
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip wheel --no-deps --wheel-dir /dist . \
 && pip install --no-deps --no-compile --prefix /install /dist/*.whl

FROM ${PYTHON_IMAGE}
LABEL org.opencontainers.image.title="vnethawk" \
      org.opencontainers.image.description="Find free, safe address space in Azure" \
      org.opencontainers.image.source="https://github.com/dbgalz11/vnethawk" \
      org.opencontainers.image.licenses="MIT"
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
COPY --from=build /install /usr/local
# pip is only needed to install, never to run. Removing it means a compromised process
# can't pull more code in with it. (Its bytes stay in the base layer; this is about
# what can be executed, not image size.)
RUN python -m pip uninstall --yes pip \
 && rm -rf /usr/local/bin/pip* \
 && useradd --uid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin vnethawk \
 && mkdir /out && chown 10001:10001 /out
USER 10001:10001
WORKDIR /out
ENTRYPOINT ["vnethawk"]
CMD ["--help"]
