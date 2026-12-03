ARG MICROMAMBA_IMAGE=mambaorg/micromamba:2.10.0-debian13

# --- Stage 1: resolve and install the conda environment ---
FROM ${MICROMAMBA_IMAGE} AS builder

# Compiler is only needed here: some pip deps (e.g. lz4/msgpack pinned by dedl-stack-client)
# have no prebuilt wheels for this Python version and are built from source.
USER root
RUN apt-get update && \
    apt-get install -y --no-install-recommends build-essential && \
    apt-get clean && rm -rf /var/lib/apt/lists/*
USER $MAMBA_USER

COPY --chown=$MAMBA_USER:$MAMBA_USER envs/dedl-core.yaml /tmp/dedl-core.yaml
RUN micromamba install --yes -n base --use-uv -f /tmp/dedl-core.yaml && \
    micromamba clean --all --force-pkgs-dirs --yes && \
    find /opt/conda -type d -name '__pycache__' -prune -exec rm -rf {} + && \
    rm /tmp/dedl-core.yaml

# --- Stage 2: runtime image with only the finished environment ---
FROM ${MICROMAMBA_IMAGE}

COPY --from=builder --chown=$MAMBA_USER:$MAMBA_USER /opt/conda /opt/conda

USER $MAMBA_USER
