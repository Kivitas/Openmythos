from mistral import mistral_1b, MistralCyberAI
cfg = mistral_1b()
model = MistralCyberAI(cfg)
total = sum((p.numel() for p in model.parameters()))
print(f'Parameters: {total:,}')
