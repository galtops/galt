# syntax=docker/dockerfile:1.7
# Clean-Host GPU QLoRA Forge Container for Galt Phase 4 (ADR-001).
#
# Hardware targets:
#   - NVIDIA RTX 4070 Ti Super (Ada Lovelace, sm_89)
#   - NVIDIA RTX 5070 Ti       (Blackwell,    sm_120)
#
# Workstation Clean-Host Rule:
#   All PyTorch, bitsandbytes, PEFT, TRL, and GGUF conversion dependencies live
#   strictly inside this container image (/opt/venv + /opt/galt-qlora) so the
#   host OS Python remains 100% stdlib-only.

ARG CUDA_IMAGE=nvidia/cuda:12.8.1-devel-ubuntu24.04
ARG LLAMA_CPP_REF=b8500

# -----------------------------------------------------------------------------
# Stage 1: Fetch pinned llama.cpp LoRA -> GGUF conversion script
# -----------------------------------------------------------------------------
FROM ubuntu:24.04 AS llama-converter

ARG LLAMA_CPP_REF
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        git \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 --branch "${LLAMA_CPP_REF}" \
        https://github.com/ggml-org/llama.cpp.git /src/llama.cpp \
    && test -f /src/llama.cpp/convert_lora_to_gguf.py

# -----------------------------------------------------------------------------
# Stage 2: CUDA 12.8 QLoRA Training & GGUF Export Runtime (sm_89 + sm_120)
# -----------------------------------------------------------------------------
FROM ${CUDA_IMAGE}

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    TORCH_CUDA_ARCH_LIST="8.9;12.0" \
    VIRTUAL_ENV=/opt/venv \
    PATH="/opt/venv/bin:${PATH}" \
    HF_HOME=/tmp/hf_home \
    GALT_LLAMA_CONVERT_SCRIPT=/opt/galt-qlora/convert_lora_to_gguf.py

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        git \
        python3 \
        python3-dev \
        python3-pip \
        python3-venv \
    && rm -rf /var/lib/apt/lists/*

# Isolate all ML dependencies inside /opt/venv with pinned versions supporting
# Qwen 3.5 / 3.6 / 3.8 hybrid Gated DeltaNet + MoE architectures (transformers 5.x,
# PEFT 0.21, TRL 1.x) and CUDA 12.8 kernels for Ada (sm_89) + Blackwell (sm_120).
RUN python3 -m venv "${VIRTUAL_ENV}" \
    && "${VIRTUAL_ENV}/bin/pip" install --upgrade pip==25.0.1 setuptools==78.1.0 wheel==0.45.1 \
    && "${VIRTUAL_ENV}/bin/pip" install --index-url https://download.pytorch.org/whl/cu128 \
        torch==2.16.0 \
    && "${VIRTUAL_ENV}/bin/pip" install \
        accelerate==1.16.0 \
        bitsandbytes==0.51.0 \
        datasets==5.2.0 \
        gguf==0.18.0 \
        peft==0.21.0 \
        protobuf==5.29.4 \
        safetensors==0.5.3 \
        sentencepiece==0.2.0 \
        transformers==5.3.0 \
        trl==1.20.0

# Install llama.cpp's matching gguf-py package + convert_lora_to_gguf.py.
COPY --from=llama-converter /src/llama.cpp/gguf-py /tmp/gguf-py
COPY --from=llama-converter /src/llama.cpp/convert_lora_to_gguf.py /opt/galt-qlora/convert_lora_to_gguf.py
RUN "${VIRTUAL_ENV}/bin/pip" install --no-deps /tmp/gguf-py \
    && rm -rf /tmp/gguf-py \
    && chmod 0755 /opt/galt-qlora/convert_lora_to_gguf.py

COPY train_qlora.py /opt/galt-qlora/train_qlora.py
RUN chmod 0755 /opt/galt-qlora/train_qlora.py

# Ubuntu 24.04 base rootfs ships a default 'ubuntu' account at UID/GID 1000;
# replace it cleanly with a dedicated non-root 'galtqlora' user (UID 1000).
RUN if id -u 1000 >/dev/null 2>&1; then \
        existing_user="$(id -nu 1000)"; \
        if [ "${existing_user}" != "galtqlora" ]; then \
            userdel -r "${existing_user}" 2>/dev/null || userdel "${existing_user}"; \
        fi; \
    fi \
    && if getent group 1000 >/dev/null 2>&1; then \
        existing_group="$(getent group 1000 | cut -d: -f1)"; \
        if [ "${existing_group}" != "galtqlora" ]; then \
            groupdel "${existing_group}"; \
        fi; \
    fi \
    && groupadd -g 1000 galtqlora \
    && useradd -m -u 1000 -g 1000 -s /usr/sbin/nologin galtqlora \
    && mkdir -p /workspace /input/dataset /output /tmp/hf_home \
    && chown -R 1000:1000 /workspace /output /tmp/hf_home

USER galtqlora
WORKDIR /workspace

ENTRYPOINT ["python3", "/opt/galt-qlora/train_qlora.py"]
