---
name: ctf-ai-ml
description: Provides AI and machine learning techniques for CTF challenges. Use when attacking ML models, crafting adversarial examples, performing model extraction, prompt injection, membership inference, training data poisoning, fine-tuning manipulation, neural network analysis, LoRA adapter exploitation, LLM jailbreaking, or solving AI-related puzzles.
license: MIT
compatibility: Requires filesystem-based agent (Claude Code or similar) with bash, Python 3, and internet access for tool installation.
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
metadata:
  user-invocable: "false"
  author: Lukasz Jagiello
---

# CTF AI/ML

Index for AI/ML CTF challenges. Match what you observe to a row and read that file; the techniques and code live in the supporting files.

## When to Pivot

- If the challenge becomes pure math, lattice reduction, or number theory with no ML component, switch to `/ctf-crypto`.
- If the task is reverse engineering a compiled ML model binary (ONNX loader, TensorRT engine, custom inference binary), switch to `/ctf-reverse`.
- If the challenge is a game or puzzle that merely uses ML as a wrapper (e.g., Python jail inside a chatbot), switch to `/ctf-misc`.

## Observed Condition → File to Read

| Observed condition | Read |
|--------------------|------|
| Fine-tuned model suppresses a behavior and the original weights are available (`2*W_orig - W_chal`) | [model-attacks.md](model-attacks.md#ml-model-weight-perturbation-negation-dicectf-2026) |
| LoRA adapter file (`adapter_model.safetensors`) next to a base model (`W_base + alpha * (B @ A)`) | [model-attacks.md](model-attacks.md#lora-adapter-weight-merging-apoorvctf-2026) |
| Model output or target is known and the input must be recovered; shared gradients (federated learning) | [model-attacks.md](model-attacks.md#ml-model-inversion-via-gradient-descent-bsidessf-2025) |
| Need two distinct inputs that produce identical encoder output | [model-attacks.md](model-attacks.md#neural-network-encoder-collision-rootaccess2026) |
| Only a query API to the model; need its parameters or decision boundary | [model-attacks.md](model-attacks.md#model-extraction-via-query-api) |
| Must decide whether a sample was in the training data (confidence score distribution) | [model-attacks.md](model-attacks.md#membership-inference-attack) |
| Service loads an uploaded checkpoint with `torch.load(weights_only=True)` on PyTorch below 2.10.0 | [model-attacks.md](model-attacks.md#cve-2026-24747-torchloadweights_onlytrue-memory-corruption) |
| Classifier must misclassify a visually unchanged input (FGSM, PGD, C&W) | [adversarial-ml.md](adversarial-ml.md#adversarial-example-generation-fgsm-pgd-cw) |
| A patch placed in the scene must cause misclassification | [adversarial-ml.md](adversarial-ml.md#adversarial-patch-generation) |
| You control training data; backdoor trigger in a model | [adversarial-ml.md](adversarial-ml.md#data-poisoning-foundational) |
| LLM with system instructions to override, directly or via retrieved documents | [llm-attacks.md](llm-attacks.md#prompt-injection-foundational) |
| LLM safety filter refuses (DAN, role play, encoding tricks, multi-turn escalation) | [llm-attacks.md](llm-attacks.md#llm-jailbreaking-foundational) |
| Word filter in front of the LLM (tokenizer splits, subword tokens) | [llm-attacks.md](llm-attacks.md#token-smuggling-foundational) |
| LLM agent with function calling / tools | [llm-attacks.md](llm-attacks.md#tool-use-exploitation-foundational) |
