import { clockSession, searchClock } from '../../src/crypto/randomness';

const out: Record<string, string | number> = {};
const fmt = (n: number) => n.toLocaleString('en-GB');

// A program seeded HMAC_DRBG from the clock at 13:00:00 UTC on 14 November 2023.
// The listener knows the day and searches it from midnight, one second per try.
const DAY = Date.UTC(2023, 10, 14) / 1000;
const at = (s: number) => searchClock(clockSession(DAY + s).sent, DAY, DAY + 86399);
const one = at(13 * 3600);
if (one.second !== DAY + 13 * 3600) throw new Error('the search must find the second');
out['rand.clock.tries'] = fmt(one.tries);
// Worst case: the last second of the day.
out['rand.clock.dayAll'] = fmt(at(86399).tries);

export default out;
