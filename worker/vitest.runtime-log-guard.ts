/**
 * Vitest global setup: fail the worker suite when workerd prints an uncaught exception.
 *
 * workerd reports an exception that escapes a request or a Durable Object as an
 * `uncaught exception` structured log, which @cloudflare/vitest-plugin writes to this
 * process's stderr. Such a line is not a Vitest unhandled error, so it never fails the run
 * by itself, and it can hide real trouble (a request still in flight when its test ends).
 *
 * Exactly one is deliberate: `VaultDurableObject.operatorRestart()` calls
 * `ctx.abort('operator point-in-time restore')`, which workerd always logs, and the tests of
 * that RPC and of the operator restore route must exercise the real abort. That line is
 * dropped, the same way the plugin drops the abort it causes itself
 * (`broken.outputGateBroken; jsg.Error: Instance dispose`). Any other uncaught exception is
 * still printed and fails the run at teardown. Tests that only need a fresh instance use
 * `evictDurableObject` from `cloudflare:test` instead of the operator restart.
 */
const UNCAUGHT = 'uncaught exception';
const DELIBERATE_ABORT = 'broken.outputGateBroken; jsg.Error: operator point-in-time restore';

type Write = typeof process.stderr.write;

function guard(stream: NodeJS.WriteStream, unexpected: string[]): () => void {
  const original = stream.write;
  const write = original.bind(stream) as (...args: unknown[]) => boolean;
  stream.write = ((chunk: unknown, ...rest: unknown[]) => {
    const text = typeof chunk === 'string' ? chunk : chunk instanceof Uint8Array ? Buffer.from(chunk).toString('utf8') : '';
    if (!text.includes(UNCAUGHT)) return write(chunk, ...rest);
    // Filter line by line, so other output that shares this chunk is still printed. workerd
    // writes each entry as an `uncaught exception; ...` line followed by its `stack:` line.
    const kept: string[] = [];
    let dropStack = false;
    for (const line of text.split(/(?<=\n)/)) {
      if (dropStack && line.startsWith('stack:')) {
        dropStack = false;
        continue;
      }
      dropStack = false;
      if (line.includes(UNCAUGHT) && line.includes(DELIBERATE_ABORT)) {
        dropStack = true;
        continue;
      }
      if (line.includes(UNCAUGHT)) unexpected.push(line.trimEnd());
      kept.push(line);
    }
    if (kept.length === 0) {
      const callback = rest.find((arg): arg is (err?: Error | null) => void => typeof arg === 'function');
      callback?.();
      return true;
    }
    const callback = rest.find((arg) => typeof arg === 'function');
    return callback === undefined ? write(kept.join('')) : write(kept.join(''), callback);
  }) as Write;
  return () => {
    stream.write = original;
  };
}

export default function setup(): () => void {
  const unexpected: string[] = [];
  const restore = [guard(process.stderr, unexpected), guard(process.stdout, unexpected)];
  return () => {
    for (const undo of restore) undo();
    if (unexpected.length > 0) {
      throw new Error(
        `workerd printed ${unexpected.length} uncaught exception(s) other than the deliberate operator restart abort; ` +
          'find the test that leaves a request failing or in flight (see the lines above)',
      );
    }
  };
}
