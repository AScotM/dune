import unittest
import json
from dataclasses import asdict
from dune import AnomalyEngine, ThresholdPolicy, BaselineSnapshot, MonitorState, MonitorConfig, SelfTestReader

class DuneTests(unittest.TestCase):
    def test_zero_baseline(self):
        engine = AnomalyEngine(ThresholdPolicy())
        event = engine.classify_deviation('eth0', 1, 1, 'rx_bps', 10, BaselineSnapshot(10,0,0,0,0), 'spike')
        self.assertIsNone(event.ratio)
        json.dumps(asdict(event), allow_nan=False)
        self.assertIsNone(engine.classify_deviation('eth0', 2, 2, 'rx_bps', 10, BaselineSnapshot(10,0,0,0,0), 'spike'))
        self.assertTrue(engine.detected)

    def test_escalation(self):
        engine = AnomalyEngine(ThresholdPolicy())
        self.assertIsNotNone(engine.classify_rate_guard('eth0',1,1,'errors',0.5,0.1,1,'errors'))
        self.assertIsNotNone(engine.classify_rate_guard('eth0',2,2,'errors',2,0.1,1,'errors'))

    def test_sampling(self):
        state = MonitorState(MonitorConfig(selftest_mode=True), SelfTestReader(3,1337))
        for _ in range(10):
            state.update()
        self.assertEqual(state.summary()['interface_count'],3)
        json.dumps(state.snapshot(),allow_nan=False)
        state.store.close()

if __name__ == '__main__':
    unittest.main()
