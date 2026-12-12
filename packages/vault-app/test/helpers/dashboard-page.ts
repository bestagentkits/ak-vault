/** Drive the real controller and views against a FakeWorld, one "page load" at a time. */
import { vi } from 'vitest';
import { AppController } from '../../src/app-controller.js';
import { memoryDeviceStore } from '../../src/keys/device-store.js';
import { newViewState, render } from '../../src/ui/views.js';
import { FakeWorld, ORIGIN, memoryPendingStore } from './fake-world.js';

export interface Page {
  controller: AppController;
  root: HTMLElement;
  navigated: string[];
  replaced: string[];
}

export interface BrowserOptions {
  /** Share device storage with another Browser (a second tab of the same profile). */
  devices?: ReturnType<typeof memoryDeviceStore>;
  locks?: Pick<LockManager, 'request'>;
}

export class Browser {
  readonly pending = memoryPendingStore();
  readonly devices: ReturnType<typeof memoryDeviceStore>;
  readonly locks: Pick<LockManager, 'request'> | undefined;
  /** Runs after the world answered and before the page sees the response (to reorder responses). */
  afterFetch: ((url: string) => Promise<void>) | null = null;
  page: Page | null = null;

  constructor(readonly world: FakeWorld, opts: BrowserOptions = {}) {
    this.devices = opts.devices ?? memoryDeviceStore();
    this.locks = opts.locks;
  }

  private readonly fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const res = await this.world.fetch(input, init);
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (this.afterFetch) await this.afterFetch(url);
    return res;
  };

  /** Load /app (or a callback URL) in a fresh page that shares storage with earlier loads. */
  async load(url: string | URL = `${ORIGIN}/app/`): Promise<Page> {
    document.body.textContent = '';
    const root = document.createElement('div');
    root.id = 'app';
    document.body.appendChild(root);
    const navigated: string[] = [];
    const replaced: string[] = [];
    const controller = new AppController({
      origin: ORIGIN,
      fetchFn: this.fetch as typeof fetch,
      pending: this.pending,
      devices: this.devices,
      subtle: crypto.subtle,
      navigate: (u) => navigated.push(u),
      replaceUrl: (u) => replaced.push(u),
      ...(this.locks ? { locks: this.locks } : {}),
    });
    const vs = newViewState();
    const rerender = (): void => render(root, controller, controller.current(), vs, rerender);
    controller.subscribe(rerender);
    await controller.boot(new URL(url));
    this.page = { controller, root, navigated, replaced };
    return this.page;
  }

  /** Full sign-in round trip through the authorization server; returns the callback page. */
  async signIn(opts: { state?: string; iss?: string } = {}): Promise<Page> {
    const start = this.page ?? (await this.load());
    await start.controller.signIn();
    const authUrl = start.navigated.at(-1);
    if (!authUrl) throw new Error('no navigation');
    return this.load(this.world.authorize(authUrl, opts));
  }

  /** Sign in, show the committed join code, run the three-code order with the owner, approve it, and reach the vault. */
  async enroll(): Promise<{ page: Page; sas: string; ownerSas: string }> {
    const page = await this.signIn();
    const { sas, ownerSas } = await answerJoin(this.world, page);
    this.world.approve2();
    await page.controller.checkApproval();
    return { page, sas, ownerSas };
  }
}

/**
 * Committed enrollment in its three-code order (spec §3.9): the page shows the
 * `akj2-` join, the owner answers with an `ako2-` offer, the page accepts it and
 * shows the `akr2-` reveal and its SAS, and the owner takes the reveal and shows
 * its SAS. Leaves the owner's enrollment pending for `world.approve2()`.
 */
export async function answerJoin(world: FakeWorld, page: Page): Promise<{ joinCode: string; offer: string; reveal: string; sas: string; ownerSas: string }> {
  const joinCode = byTestId(page.root, 'join-code').textContent!;
  const offer = world.offer2For(joinCode).code;
  await page.controller.submitOffer(offer);
  const reveal = byTestId(page.root, 'reveal-code').textContent!;
  const sas = byTestId(page.root, 'sas').textContent!.replace(/\s/g, '');
  const ownerSas = world.takeReveal(reveal);
  return { joinCode, offer, reveal, sas, ownerSas };
}

export function byTestId(root: ParentNode, id: string): HTMLElement {
  const el = root.querySelector(`[data-testid="${id}"]`);
  if (!el) throw new Error(`missing ${id}`);
  return el as HTMLElement;
}

export function allByTestId(root: ParentNode, id: string): HTMLElement[] {
  return [...root.querySelectorAll(`[data-testid="${id}"]`)] as HTMLElement[];
}

/** Poll until an async dashboard effect lands. The generous timeout keeps these tests from flaking on a CPU-starved runner; a real hang fails after 30s, inside the 60s test timeout. */
export function settle<T>(check: () => T | Promise<T>): Promise<T> {
  return vi.waitFor(check, { timeout: 30_000, interval: 20 });
}
