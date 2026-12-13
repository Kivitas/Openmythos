const PROVIDERS = ["local", "openai", "anthropic", "gemini", "mistral", "openrouter"] as const;
export type ProviderName = (typeof PROVIDERS)[number];
export type ScanStrategy = "Fast" | "Balanced" | "Deep" | "Research" | "Recursive";

export interface OpenmythosSettingsShape {
  provider: ProviderName;
  model: string;
  strategy: ScanStrategy;
  maxBranches: number;
  qualityThreshold: number;
  localModelDir: string;
  pipelineMaxTokens?: number;
  pipelineTemperature?: number;
}

export function validateSettingsShape(value: OpenmythosSettingsShape): string[] {
  const errors: string[] = [];
  if (!PROVIDERS.includes(value.provider)) errors.push("provider is unsupported");
  if (value.provider !== "local" && !value.model?.trim()) {
    errors.push("model is required for a hosted provider");
  }
  if (!Number.isInteger(value.maxBranches) || value.maxBranches < 1 || value.maxBranches > 12) {
    errors.push("maxBranches must be an integer between 1 and 12");
  }
  if (!Number.isFinite(value.qualityThreshold) || value.qualityThreshold < 0 || value.qualityThreshold > 25) {
    errors.push("qualityThreshold must be between 0 and 25");
  }
  const tokens = value.pipelineMaxTokens;
  if (tokens !== undefined && (!Number.isInteger(tokens) || tokens < 100 || tokens > 16000)) {
    errors.push("pipelineMaxTokens must be an integer between 100 and 16000");
  }
  const temperature = value.pipelineTemperature;
  if (temperature !== undefined && (!Number.isFinite(temperature) || temperature < 0 || temperature > 2)) {
    errors.push("pipelineTemperature must be between 0 and 2");
  }
  return errors;
}
