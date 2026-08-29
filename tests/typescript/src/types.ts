/**
 * TypeScript type definitions for NeuralOS IPC protocol
 */

export interface NeuralShellClientConfig {
  socketPath: string;
  timeout?: number;
  model?: string;
}

export interface TranslationResult {
  command: string;
  confidence: number;
  explanation?: string;
  safetyLevel: 'safe' | 'warning' | 'dangerous';
}

export interface InferenceRequest {
  model: string;
  prompt: string;
  temperature?: number;
  topP?: number;
  maxTokens?: number;
  stream?: boolean;
  toolDefinitions?: Record<string, ToolDefinition>;
}

export interface ToolDefinition {
  name: string;
  description: string;
  parameters: Record<string, unknown>;
}

export interface InferenceResponse {
  requestId: string;
  done: boolean;
  content: string;
  tokenCount: number;
  finishReason: string;
  toolCall?: ToolCall;
}

export interface ToolCall {
  name: string;
  argumentsJson: string;
  result?: string;
  isRequest: boolean;
}

export interface StreamToken {
  requestId: string;
  tokenText: string;
  tokenIndex: number;
  logprob?: number;
  stop: boolean;
  finishReason?: string;
}

export interface AuthRequest {
  version: number;
  uid: number;
  daemonName: string;
  instanceId: string;
  capabilityToken: string;
  acceptedSchemas: string[];
}

export interface AuthResponse {
  accepted: boolean;
  negotiatedVersion: number;
  connectionId: string;
  acceptedSchemas: string[];
  serverIdentity: string;
  serverPid: number;
  grantedCapabilities: string[];
  errorMessage?: string;
}

export interface TelemetryFrame {
  timestampNs: number;
  topic: 'cpu' | 'memory' | 'disk' | 'network' | 'sched' | 'llm' | 'secmon';
  severity: 'info' | 'warn' | 'error' | 'critical';
  source: string;
  tags: Record<string, string>;
  message: string;
}

export interface Alert {
  alertId: string;
  timestampNs: number;
  sourceSubsystem: string;
  alertType: AlertType;
  severity: AlertSeverity;
  confidence: number;
  subject: string;
  description: string;
  affectedEntity: AffectedEntity;
  rawFeatures: Record<string, string>;
  recommendedAction: string;
  autoActionTaken: string;
  correlationId?: string;
}

export type AlertType =
  | 'ANOMALY_DETECTED'
  | 'SYSCALL_VIOLATION'
  | 'FILE_ACCESS_VIOLATION'
  | 'NETWORK_ANOMALY'
  | 'PROCESS_ANOMALY'
  | 'MODEL_INFERENCE_ANOMALY'
  | 'RESOURCE_EXCEEDED'
  | 'UNAUTHORIZED_ACCESS';

export type AlertSeverity = 'INFO' | 'WARN' | 'HIGH' | 'CRITICAL';

export interface AffectedEntity {
  type: 'process' | 'file' | 'socket' | 'user' | 'cgroup';
  pid?: number;
  uid?: number;
  path?: string;
  cgroup?: string;
}

/**
 * NeuralShell client implementation
 */
export class NeuralShellClient {
  private socketPath: string;
  private timeout: number;
  private model: string;
  private memory: ConversationEntry[] = [];

  constructor(config: NeuralShellClientConfig) {
    this.socketPath = config.socketPath;
    this.timeout = config.timeout ?? 5000;
    this.model = config.model ?? 'neural-shell-3b-q4';
  }

  async translate(nl: string): Promise<TranslationResult> {
    // In production: connect to aikd and translate
    // For testing: pattern matching stub
    const lower = nl.toLowerCase();
    let command = '';
    let confidence = 0.5;

    if (lower.includes('show me files')) {
      command = 'find ~/ -mtime -7 -type f';
      confidence = 0.9;
    } else if (lower.includes('disk')) {
      command = 'df -h';
      confidence = 0.95;
    } else if (lower.includes('process')) {
      command = 'ps aux';
      confidence = 0.9;
    } else {
      command = `echo '${nl}'`;
      confidence = 0.3;
    }

    return {
      command,
      confidence,
      safetyLevel: this.isDangerous(command) ? 'dangerous' : 'safe',
    };
  }

  isDangerous(cmd: string): boolean {
    const patterns = [
      /rm\s+-rf\s+\//,
      /dd\s+if=\/dev\/zero/,
      /:\(\)\{:/,
      /mkfs\.\w+\s+\/dev/,
      /chmod\s+-R\s+777\s+\//,
    ];
    return patterns.some(p => p.test(cmd));
  }

  async remember(query: string, command: string): Promise<void> {
    this.memory.push({ query, command, timestamp: Date.now() });
  }

  async recall(): Promise<ConversationEntry[]> {
    return this.memory;
  }

  async recallSimilar(query: string): Promise<ConversationEntry[]> {
    const terms = query.toLowerCase().split(/\s+/);
    return this.memory.filter(entry =>
      terms.some(term => entry.query.toLowerCase().includes(term))
    );
  }

  async infer(request: InferenceRequest): Promise<InferenceResponse> {
    // Stub: in production, connect to aikd socket
    return {
      requestId: `req-${Date.now()}`,
      done: true,
      content: `Translated: ${request.prompt}`,
      tokenCount: 5,
      finishReason: 'stop',
    };
  }

  async inferStream(
    request: InferenceRequest,
    onToken: (token: string) => void
  ): Promise<void> {
    const words = request.prompt.split(/\s+/);
    for (let i = 0; i < words.length; i++) {
      await new Promise(resolve => setTimeout(resolve, 10));
      onToken(words[i] + ' ');
    }
  }
}

interface ConversationEntry {
  query: string;
  command: string;
  timestamp: number;
}
