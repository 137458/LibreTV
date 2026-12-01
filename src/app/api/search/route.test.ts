import { describe, expect, it } from 'vitest';
import { runWithConcurrencyLimit } from './route';

/** 搜索并发限流单测：峰值并发受控、结果按原序回填。 */
describe('runWithConcurrencyLimit', () => {
  it('并发数不超过上限，结果按原序回填', async () => {
    let running = 0;
    let peak = 0;
    const tasks = Array.from({ length: 20 }, (_, i) => async () => {
      running++;
      peak = Math.max(peak, running);
      await new Promise((r) => setTimeout(r, 20));
      running--;
      return i * 2;
    });
    const results = await runWithConcurrencyLimit(tasks, 5);
    expect(peak).toBeLessThanOrEqual(5);
    expect(peak).toBeGreaterThan(1);
    expect(results).toEqual(Array.from({ length: 20 }, (_, i) => i * 2));
  });

  it('空任务与 limit 大于任务数时正常返回', async () => {
    expect(await runWithConcurrencyLimit([], 5)).toEqual([]);
    expect(await runWithConcurrencyLimit([async () => 1, async () => 2], 10)).toEqual([1, 2]);
  });
});
