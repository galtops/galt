#!/usr/bin/env python3
"""Galt Phase 4 Clean-Room QLoRA Fine-Tuning & GGUF Adapter Entrypoint.

Defense-in-Depth (ADR-001):
  Step 1 executes strictly with Python stdlib BEFORE importing PyTorch/TRL:
    - Reads <dataset-dir>/attestation.json (refusing symlinks)
    - Verifies clean_room_verified is True (exact boolean True)
    - Verifies every license in license_counts is in ALLOWED_CLEAN_ROOM_LICENSES
    - Verifies record_count > 0
    - Computes SHA-256 over <dataset-dir>/<dataset_file> and aborts non-zero on
      any digest mismatch, empty corpus, or non-permissive record license.

  Step 2 loads the 4-bit NF4 base socket (bfloat16 compute for Ada sm_89 and
  Blackwell sm_120), trains a LoRA adapter on chatml_train.jsonl with
  assistant-only completion loss masking, converts the saved PEFT adapter to
  <output-dir>/<adapter-name>.gguf via llama.cpp's convert_lora_to_gguf.py,
  validates the binary GGUF v2/v3 header, and writes forge_manifest.json.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import inspect
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any

ALLOWED_CLEAN_ROOM_LICENSES = frozenset({
    "Apache-2.0",
    "MIT",
    "CC0-1.0",
    "User-Authored",
})

DEFAULT_TARGET_MODULES = (
    "q_proj,k_proj,v_proj,o_proj,"
    "in_proj_qkv,in_proj_z,in_proj_a,in_proj_b,out_proj,"
    "gate_proj,up_proj,down_proj"
)
VISION_TOWER_PATH_TOKENS = (
    "visual",
    "vision_tower",
    "vision_model",
    "multi_modal_projector",
    "mm_projector",
    "audio_tower",
)
VISION_TOWER_EXCLUDE_REGEX = (
    r".*(visual|vision_tower|vision_model|multi_modal_projector|mm_projector|audio_tower).*"
)
DEFAULT_CONVERT_SCRIPT = "/opt/galt-qlora/convert_lora_to_gguf.py"
GGUF_MAGIC = b"GGUF"


class CleanRoomPreFlightError(RuntimeError):
    """Raised when pre-flight dataset attestation or clean-room checks fail."""


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Galt clean-room 4-bit NF4 QLoRA trainer and GGUF exporter.",
    )
    parser.add_argument(
        "--dataset-dir",
        required=True,
        help="Directory containing attestation.json and chatml_train.jsonl.",
    )
    parser.add_argument(
        "--base-model",
        required=True,
        help="HuggingFace base model ID or mounted offline model directory.",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        help="Output directory for <adapter-name>.gguf and forge_manifest.json.",
    )
    parser.add_argument(
        "--adapter-name",
        default="adapter",
        help="Output GGUF adapter name (with or without .gguf extension).",
    )
    parser.add_argument(
        "--lora-rank",
        type=int,
        default=16,
        help="LoRA rank r (default: 16).",
    )
    parser.add_argument(
        "--lora-alpha",
        type=int,
        default=32,
        help="LoRA scaling alpha (default: 32).",
    )
    parser.add_argument(
        "--max-seq-len",
        type=int,
        default=4096,
        help="Maximum sequence token length (default: 4096).",
    )
    parser.add_argument(
        "--epochs",
        type=int,
        default=3,
        help="Number of training epochs (default: 3).",
    )
    parser.add_argument(
        "--learning-rate",
        type=float,
        default=2e-4,
        help="Peak AdamW learning rate (default: 2e-4).",
    )
    parser.add_argument(
        "--target-modules",
        default=DEFAULT_TARGET_MODULES,
        help="Comma-separated projection modules to adapt.",
    )
    return parser.parse_args(argv)


def _open_regular_nofollow(path: Path) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not os.path.samestat(st, os.lstat(str(path))):
            raise CleanRoomPreFlightError(f"TOCTOU stat mismatch on {path}")
        import stat as stat_mod

        if not stat_mod.S_ISREG(st.st_mode):
            raise CleanRoomPreFlightError(f"{path} is not a regular file")
        chunks: list[bytes] = []
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def sha256_file_nofollow(path: Path) -> tuple[str, int]:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags)
    try:
        import stat as stat_mod

        st = os.fstat(fd)
        if not os.path.samestat(st, os.lstat(str(path))):
            raise CleanRoomPreFlightError(f"TOCTOU stat mismatch on {path}")
        if not stat_mod.S_ISREG(st.st_mode):
            raise CleanRoomPreFlightError(f"{path} is not a regular file")
        hasher = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            hasher.update(chunk)
            total += len(chunk)
        return hasher.hexdigest(), total
    finally:
        os.close(fd)


def verify_preflight_attestation(
    dataset_dir: Path,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Step 1: Mandatory ADR-001 clean-room attestation & SHA-256 verification."""
    if not dataset_dir.exists() or dataset_dir.is_symlink() or not dataset_dir.is_dir():
        raise CleanRoomPreFlightError(
            f"dataset directory {dataset_dir} is missing, not a directory, or a symlink"
        )

    att_path = dataset_dir / "attestation.json"
    if not att_path.exists() or att_path.is_symlink():
        raise CleanRoomPreFlightError(
            f"missing or symlinked attestation.json in {dataset_dir}"
        )

    try:
        raw_att = _open_regular_nofollow(att_path)
        attestation = json.loads(raw_att.decode("utf-8"))
    except CleanRoomPreFlightError:
        raise
    except Exception as exc:
        raise CleanRoomPreFlightError(f"invalid attestation.json: {exc}") from exc

    if not isinstance(attestation, dict):
        raise CleanRoomPreFlightError("attestation.json root must be a JSON object")

    clean_verified = attestation.get("clean_room_verified")
    if not (isinstance(clean_verified, bool) and clean_verified is True):
        raise CleanRoomPreFlightError(
            f"clean_room_verified must be boolean True, got {clean_verified!r}"
        )

    record_count = attestation.get("record_count")
    if isinstance(record_count, bool) or not isinstance(record_count, int) or record_count <= 0:
        raise CleanRoomPreFlightError(
            f"record_count must be a positive integer > 0, got {record_count!r}"
        )

    license_counts = attestation.get("license_counts")
    if not isinstance(license_counts, dict) or not license_counts:
        raise CleanRoomPreFlightError(
            "license_counts must be a non-empty license map"
        )

    total_licensed = 0
    for lic, count in license_counts.items():
        if not isinstance(lic, str) or lic not in ALLOWED_CLEAN_ROOM_LICENSES:
            raise CleanRoomPreFlightError(
                f"disallowed non-clean-room license {lic!r} in attestation.json "
                f"(allowed: {sorted(ALLOWED_CLEAN_ROOM_LICENSES)})"
            )
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise CleanRoomPreFlightError(
                f"invalid license count {count!r} for {lic!r}"
            )
        total_licensed += count

    if total_licensed <= 0:
        raise CleanRoomPreFlightError("license_counts sum must be > 0")

    dataset_file = attestation.get("dataset_file")
    if (
        not isinstance(dataset_file, str)
        or not dataset_file.strip()
        or "/" in dataset_file
        or "\\" in dataset_file
        or dataset_file in {".", ".."}
    ):
        raise CleanRoomPreFlightError(
            f"unsafe or invalid dataset_file {dataset_file!r} in attestation.json"
        )

    expected_sha256 = attestation.get("dataset_sha256")
    if not isinstance(expected_sha256, str) or len(expected_sha256.strip()) != 64:
        raise CleanRoomPreFlightError(
            f"invalid dataset_sha256 {expected_sha256!r} in attestation.json"
        )
    expected_sha256 = expected_sha256.strip().lower()

    dataset_path = dataset_dir / dataset_file
    if not dataset_path.exists() or dataset_path.is_symlink():
        raise CleanRoomPreFlightError(
            f"dataset file {dataset_path} is missing or a symlink"
        )

    actual_sha256, actual_bytes = sha256_file_nofollow(dataset_path)
    if not hmac.compare_digest(actual_sha256, expected_sha256):
        raise CleanRoomPreFlightError(
            f"dataset SHA-256 mismatch for {dataset_file}: "
            f"attestation={expected_sha256} actual={actual_sha256}"
        )

    expected_bytes = attestation.get("dataset_bytes")
    if isinstance(expected_bytes, int) and not isinstance(expected_bytes, bool):
        if expected_bytes != actual_bytes:
            raise CleanRoomPreFlightError(
                f"dataset byte size mismatch: attestation={expected_bytes} actual={actual_bytes}"
            )

    raw_jsonl = _open_regular_nofollow(dataset_path).decode("utf-8")
    records: list[dict[str, Any]] = []
    for idx, raw_line in enumerate(raw_jsonl.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            row = json.loads(stripped)
        except Exception as exc:
            raise CleanRoomPreFlightError(
                f"{dataset_file}:{idx}: invalid JSONL line: {exc}"
            ) from exc
        if not isinstance(row, dict):
            raise CleanRoomPreFlightError(f"{dataset_file}:{idx}: expected JSON object")
        row_lic = row.get("source_license")
        if row_lic not in ALLOWED_CLEAN_ROOM_LICENSES:
            raise CleanRoomPreFlightError(
                f"{dataset_file}:{idx}: disallowed row source_license {row_lic!r}"
            )
        msgs = row.get("messages")
        if not isinstance(msgs, list) or len(msgs) < 2:
            raise CleanRoomPreFlightError(
                f"{dataset_file}:{idx}: ChatML record requires >= 2 messages"
            )
        if not isinstance(msgs[-1], dict) or msgs[-1].get("role") != "assistant":
            raise CleanRoomPreFlightError(
                f"{dataset_file}:{idx}: final ChatML turn must have role='assistant'"
            )
        if not str(msgs[-1].get("content", "")).strip():
            raise CleanRoomPreFlightError(
                f"{dataset_file}:{idx}: empty assistant completion is not allowed"
            )
        records.append(row)

    if len(records) != record_count:
        raise CleanRoomPreFlightError(
            f"dataset record count mismatch: attestation={record_count} actual={len(records)}"
        )

    return attestation, records


def normalize_adapter_filename(adapter_name: str) -> tuple[str, str]:
    cleaned = adapter_name.strip()
    if not cleaned or "/" in cleaned or "\\" in cleaned or cleaned in {".", ".."}:
        raise ValueError(f"invalid --adapter-name {adapter_name!r}")
    if cleaned.lower().endswith(".gguf"):
        stem = cleaned[:-5]
    else:
        stem = cleaned
    if not stem or stem.startswith("-"):
        raise ValueError(f"invalid adapter stem derived from {adapter_name!r}")
    return stem, f"{stem}.gguf"


def validate_gguf_header(gguf_path: Path) -> None:
    raw = _open_regular_nofollow(gguf_path)
    if len(raw) < 24:
        raise RuntimeError(f"converted GGUF {gguf_path} is truncated ({len(raw)} bytes < 24)")
    if raw[:4] != GGUF_MAGIC:
        raise RuntimeError(f"converted GGUF {gguf_path} has bad magic {raw[:4]!r}")
    version, tensor_count, _kv_count = struct.unpack("<IQQ", raw[4:24])
    if version not in (2, 3):
        raise RuntimeError(f"converted GGUF {gguf_path} unsupported version {version}")
    if tensor_count == 0:
        raise RuntimeError(f"converted GGUF {gguf_path} contains 0 tensors")


def write_atomic_json(target_path: Path, payload: dict[str, Any]) -> None:
    encoded = (json.dumps(payload, indent=2, sort_keys=False) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target_path.name}.tmp-",
        dir=str(target_path.parent),
    )
    try:
        os.write(fd, encoded)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, str(target_path))
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def run_qlora_training_and_export(
    args: argparse.Namespace,
    attestation: dict[str, Any],
    records: list[dict[str, Any]],
) -> None:
    """Step 2: 4-bit NF4 QLoRA SFT with assistant-only loss + GGUF conversion."""
    if args.lora_rank <= 0 or args.lora_alpha <= 0:
        raise ValueError("--lora-rank and --lora-alpha must be > 0")
    if args.max_seq_len < 512:
        raise ValueError("--max-seq-len must be >= 512")
    if args.epochs <= 0:
        raise ValueError("--epochs must be > 0")
    if args.learning_rate <= 0:
        raise ValueError("--learning-rate must be > 0")

    target_modules = [
        m.strip() for m in args.target_modules.split(",") if m.strip()
    ]
    if not target_modules:
        raise ValueError("--target-modules requires at least one projection module")

    adapter_stem, adapter_file = normalize_adapter_filename(args.adapter_name)
    output_dir = Path(args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    # Deferred ML imports so Step 1 clean-room guards fail fast in <10ms.
    import torch
    from datasets import Dataset
    from peft import LoraConfig, prepare_model_for_kbit_training
    import transformers
    from transformers import (
        AutoConfig,
        AutoModelForCausalLM,
        AutoTokenizer,
        BitsAndBytesConfig,
    )
    import trl
    from trl import SFTConfig, SFTTrainer

    is_local_base = os.path.isdir(args.base_model)
    tokenizer = AutoTokenizer.from_pretrained(
        args.base_model,
        trust_remote_code=False,
        local_files_only=is_local_base,
    )
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    tokenizer.padding_side = "right"

    bnb_config = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.bfloat16,
        bnb_4bit_use_double_quant=True,
    )

    # Explicitly load the text-only CausalLM backbone (e.g. Qwen3_5ForCausalLM /
    # Qwen3_5MoeForCausalLM in transformers 5.x) so unified multimodal checkpoints
    # (Qwen/Qwen3.5-9B, Qwen/Qwen3.8-27B, Qwen/Qwen3.6-35B-A3B) drop their vision
    # tower from VRAM instead of instantiating ForConditionalGeneration wrappers.
    base_cfg = AutoConfig.from_pretrained(
        args.base_model,
        trust_remote_code=False,
        local_files_only=is_local_base,
    )
    causal_cls = AutoModelForCausalLM
    model_type = str(getattr(base_cfg, "model_type", "")).lower()
    if model_type in {"qwen3_5", "qwen3_5_text"} and hasattr(transformers, "Qwen3_5ForCausalLM"):
        causal_cls = getattr(transformers, "Qwen3_5ForCausalLM")
    elif model_type in {"qwen3_5_moe", "qwen3_6_moe"} and hasattr(transformers, "Qwen3_5MoeForCausalLM"):
        causal_cls = getattr(transformers, "Qwen3_5MoeForCausalLM")

    model = causal_cls.from_pretrained(
        args.base_model,
        quantization_config=bnb_config,
        torch_dtype=torch.bfloat16,
        device_map="auto",
        trust_remote_code=False,
        local_files_only=is_local_base,
    )
    model.config.use_cache = False
    model = prepare_model_for_kbit_training(model)

    # Intersect requested target_modules against actual non-vision linear projections
    # in the language backbone (supporting both split in_proj_a/in_proj_b and fused
    # in_proj_ba GatedDeltaNet variants while excluding any vision/audio tower paths).
    available_lang_leaves: set[str] = set()
    for mod_name, mod in model.named_modules():
        if not mod_name:
            continue
        parts = mod_name.split(".")
        if any(tok in parts for tok in VISION_TOWER_PATH_TOKENS):
            continue
        cls_name = type(mod).__name__.lower()
        if isinstance(mod, torch.nn.Linear) or "linear" in cls_name:
            available_lang_leaves.add(parts[-1])

    resolved_targets: list[str] = []
    for req_mod in target_modules:
        if req_mod in available_lang_leaves:
            if req_mod not in resolved_targets:
                resolved_targets.append(req_mod)
        elif req_mod in {"in_proj_a", "in_proj_b"} and "in_proj_ba" in available_lang_leaves:
            if "in_proj_ba" not in resolved_targets:
                resolved_targets.append("in_proj_ba")
        elif req_mod == "in_proj_ba":
            for split_mod in ("in_proj_a", "in_proj_b"):
                if split_mod in available_lang_leaves and split_mod not in resolved_targets:
                    resolved_targets.append(split_mod)

    if not resolved_targets:
        raise RuntimeError(
            f"none of requested --target-modules {target_modules} matched language-backbone "
            f"linear layers (available leaf projections: {sorted(available_lang_leaves)})"
        )

    lora_kwargs: dict[str, Any] = {
        "r": args.lora_rank,
        "lora_alpha": args.lora_alpha,
        "lora_dropout": 0.05,
        "bias": "none",
        "task_type": "CAUSAL_LM",
        "target_modules": resolved_targets,
    }
    if "exclude_modules" in inspect.signature(LoraConfig.__init__).parameters:
        lora_kwargs["exclude_modules"] = VISION_TOWER_EXCLUDE_REGEX
    lora_config = LoraConfig(**lora_kwargs)

    work_tmp = Path(tempfile.mkdtemp(prefix=".galt-qlora-", dir=str(output_dir)))
    try:
        ckpt_dir = work_tmp / "trainer_out"
        peft_dir = work_tmp / "peft_adapter"
        base_cfg_dir = work_tmp / "base_config"

        sft_init_params = inspect.signature(SFTConfig.__init__).parameters
        sft_kwargs: dict[str, Any] = {
            "output_dir": str(ckpt_dir),
            "num_train_epochs": float(args.epochs),
            "per_device_train_batch_size": 1,
            "gradient_accumulation_steps": min(4, max(1, len(records))),
            "learning_rate": float(args.learning_rate),
            "bf16": True,
            "logging_steps": 1,
            "save_strategy": "no",
            "report_to": "none",
            "optim": "paged_adamw_8bit",
            "lr_scheduler_type": "cosine",
            "warmup_ratio": 0.05,
        }
        if "max_length" in sft_init_params:
            sft_kwargs["max_length"] = args.max_seq_len
        elif "max_seq_length" in sft_init_params:
            sft_kwargs["max_seq_length"] = args.max_seq_len

        trainer_init_params = inspect.signature(SFTTrainer.__init__).parameters

        if "completion_only_loss" in sft_init_params:
            # TRL >= 0.16 native prompt-completion dataset masking: labels=-100
            # on all system + user + assistant-header tokens so loss is computed
            # strictly over assistant completions.
            sft_kwargs["completion_only_loss"] = True
            prompt_completion_rows = [
                {
                    "prompt": row["messages"][:-1],
                    "completion": [row["messages"][-1]],
                }
                for row in records
            ]
            train_dataset = Dataset.from_list(prompt_completion_rows)
            sft_config = SFTConfig(**sft_kwargs)
            trainer_kwargs: dict[str, Any] = {
                "model": model,
                "args": sft_config,
                "train_dataset": train_dataset,
                "peft_config": lora_config,
            }
            if "processing_class" in trainer_init_params:
                trainer_kwargs["processing_class"] = tokenizer
            else:
                trainer_kwargs["tokenizer"] = tokenizer
            trainer = SFTTrainer(**trainer_kwargs)
        else:
            # Fallback for earlier TRL releases using DataCollatorForCompletionOnlyLM.
            collator_cls = getattr(trl, "DataCollatorForCompletionOnlyLM")
            formatted_rows = [
                {
                    "text": tokenizer.apply_chat_template(
                        row["messages"],
                        tokenize=False,
                        add_generation_prompt=False,
                    )
                }
                for row in records
            ]
            if "dataset_text_field" in sft_init_params:
                sft_kwargs["dataset_text_field"] = "text"
            train_dataset = Dataset.from_list(formatted_rows)
            collator = collator_cls(
                response_template="<|im_start|>assistant\n",
                tokenizer=tokenizer,
            )
            sft_config = SFTConfig(**sft_kwargs)
            trainer_kwargs = {
                "model": model,
                "args": sft_config,
                "train_dataset": train_dataset,
                "peft_config": lora_config,
                "data_collator": collator,
            }
            if "processing_class" in trainer_init_params:
                trainer_kwargs["processing_class"] = tokenizer
            else:
                trainer_kwargs["tokenizer"] = tokenizer
            trainer = SFTTrainer(**trainer_kwargs)

        train_result = trainer.train()
        train_loss = float(getattr(train_result, "training_loss", 0.0))

        peft_dir.mkdir(parents=True, exist_ok=True)
        trainer.model.save_pretrained(str(peft_dir))
        tokenizer.save_pretrained(str(peft_dir))

        # Materialize base model config locally when --base-model was an HF repo
        # ID so convert_lora_to_gguf.py runs 100% locally without extra Hub calls.
        if is_local_base:
            convert_base_dir = args.base_model
        else:
            base_cfg_dir.mkdir(parents=True, exist_ok=True)
            model.config.save_pretrained(str(base_cfg_dir))
            tokenizer.save_pretrained(str(base_cfg_dir))
            convert_base_dir = str(base_cfg_dir)

        convert_script = os.environ.get(
            "GALT_LLAMA_CONVERT_SCRIPT",
            DEFAULT_CONVERT_SCRIPT,
        )
        if not os.path.isfile(convert_script):
            raise FileNotFoundError(
                f"llama.cpp LoRA GGUF converter not found at {convert_script}"
            )

        tmp_gguf = work_tmp / adapter_file
        cmd = [
            sys.executable,
            convert_script,
            "--base",
            convert_base_dir,
            "--outtype",
            "f16",
            "--outfile",
            str(tmp_gguf),
            str(peft_dir),
        ]
        subprocess.run(cmd, check=True)

        validate_gguf_header(tmp_gguf)
        adapter_sha256, _ = sha256_file_nofollow(tmp_gguf)

        final_gguf = output_dir / adapter_file
        os.chmod(str(tmp_gguf), 0o644)
        os.replace(str(tmp_gguf), str(final_gguf))

        forge_manifest = {
            "adapter_file": adapter_file,
            "adapter_sha256": adapter_sha256,
            "base_model": args.base_model,
            "dataset_sha256": attestation["dataset_sha256"],
            "record_count": attestation["record_count"],
            "lora_rank": args.lora_rank,
            "lora_alpha": args.lora_alpha,
            "train_loss": train_loss,
        }
        write_atomic_json(output_dir / "forge_manifest.json", forge_manifest)
    finally:
        shutil.rmtree(work_tmp, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        attestation, records = verify_preflight_attestation(Path(args.dataset_dir))
    except CleanRoomPreFlightError as exc:
        print(f"galt clean-room preflight rejected: {exc}", file=sys.stderr)
        return 2

    try:
        run_qlora_training_and_export(args, attestation, records)
    except Exception as exc:
        print(f"galt cartridge training failed: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
