#!/usr/bin/env python3
"""H5 delayed_first_read: a user creates a report and opens it for the FIRST time >= 30 min later, with no POST nearby.
Legitimate but "new to me" access (docs/KE-HOACH-THU-BO-SUNG-2026-12-11.md). Runs beside the v8 background runner and
reuses the v8b hard-benign generator (H1-H4 still occur, at lower weight). Own objects only.

  python3 tests/campaign_hardbenign_h5.py run --out <new dir> [--windows plan.windows.json] [--hours 40]
"""
import campaign_hardbenign_v8b as base

H5 = 'H5_delayed_first_read'
DELAY = (1800, 5400)      # first read 30-90 min after creation


class DelayedRead(base.HardBenign):
    def h5(self, actor, ep):
        """Read one report that is due; otherwise create one and leave it unread."""
        pending = self.state[actor].setdefault('pending', [])
        now = self.clock.time()
        due = [p for p in pending if p[1] <= now]
        if due:
            pending.remove(due[0])
            self.read(actor, ('report', due[0][0]), H5, ep)
        else:
            obj = self.create_report(actor, H5 + '_create', ep)
            # not readable by H1/H3/H4 before its first H5 read
            self.state[actor]['reports'].remove(obj[1])
            pending.append([obj[1], now + self.rng(actor).uniform(*DELAY)])
            self._save_state()
            return
        self.state[actor]['reports'].append(due[0][0])
        self._save_state()

    def choose(self, actor):
        if self.rng(actor).random() < 0.6:
            return 'H5'
        return super().choose(actor)


if __name__ == '__main__':
    base.HardBenign = DelayedRead
    base.main()
