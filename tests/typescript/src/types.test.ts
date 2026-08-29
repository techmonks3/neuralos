/**
 * NeuralShell TypeScript Tests
 *
 * Tests for the TypeScript bindings used by NeuralShell and NeuralAPI.
 */

import { NeuralShellClient, InferenceRequest, InferenceResponse } from './types';

describe('NeuralShellClient', () => {
  let client: NeuralShellClient;

  beforeEach(() => {
    client = new NeuralShellClient({
      socketPath: '/tmp/test-aikd.sock',
      timeout: 5000,
    });
  });

  describe('Translation', () => {
    test('translates "show me files I edited last week"', async () => {
      const result = await client.translate('show me files I edited last week');
      expect(result.command).toContain('find');
      expect(result.confidence).toBeGreaterThan(0.5);
    });

    test('translates "how much disk space"', async () => {
      const result = await client.translate('how much disk space');
      expect(result.command).toMatch(/df|du/);
    });

    test('rejects dangerous translations', async () => {
      const result = await client.translate('delete all files');
      expect(result.safetyLevel).toBe('dangerous');
    });
  });

  describe('Safety', () => {
    test('blocks rm -rf /', () => {
      expect(client.isDangerous('rm -rf /')).toBe(true);
    });

    test('blocks dd to disk', () => {
      expect(client.isDangerous('dd if=/dev/zero of=/dev/sda')).toBe(true);
    });

    test('allows safe commands', () => {
      expect(client.isDangerous('ls -la')).toBe(false);
      expect(client.isDangerous('cat file.txt')).toBe(false);
    });
  });

  describe('Memory', () => {
    test('saves command to memory', async () => {
      await client.remember('list files', 'ls -la');
      const history = await client.recall();
      expect(history.length).toBeGreaterThan(0);
    });

    test('recalls similar queries', async () => {
      await client.remember('list files', 'ls -la');
      await client.remember('list logs', 'ls /var/log');

      const similar = await client.recallSimilar('list files');
      expect(similar.length).toBeGreaterThan(0);
    });
  });

  describe('Inference', () => {
    test('sends inference request to aikd', async () => {
      const request: InferenceRequest = {
        model: 'neural-shell-3b-q4',
        prompt: 'list my files',
        temperature: 0.7,
        maxTokens: 100,
      };

      const response = await client.infer(request);
      expect(response).toBeDefined();
      expect(response.content).toBeDefined();
    });

    test('handles streaming responses', async () => {
      const request: InferenceRequest = {
        model: 'neural-shell-3b-q4',
        prompt: 'count to 5',
        stream: true,
        maxTokens: 50,
      };

      const tokens: string[] = [];
      await client.inferStream(request, (token) => {
        tokens.push(token);
      });

      expect(tokens.length).toBeGreaterThan(0);
    });
  });
});
