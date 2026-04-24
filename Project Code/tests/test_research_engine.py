import unittest
import math
from server import calculate_entropy, coefficient_of_variation, compute_risk

class TestResearchEngine(unittest.TestCase):
    def test_entropy(self):
        # All zeros -> Entropy 0
        self.assertEqual(calculate_entropy(b'\x00' * 100), 0.0)
        
        # Max entropy for 256 unique bytes -> log2(256) = 8.0
        self.assertEqual(calculate_entropy(bytes(range(256))), 8.0)
        
        # Empty payload
        self.assertEqual(calculate_entropy(b''), 0.0)

    def test_coefficient_of_variation(self):
        # Empty or single item -> 0.0
        self.assertEqual(coefficient_of_variation([]), 0.0)
        self.assertEqual(coefficient_of_variation([10]), 0.0)
        
        # Constant intervals -> CV 0
        self.assertEqual(coefficient_of_variation([10, 10, 10, 10]), 0.0)
        
        # Variable intervals
        # Mean = 2, Variance = ((1-2)^2 + (3-2)^2)/2 = 1.0, StdDev = 1.0
        # CV = StdDev / Mean = 1.0 / 2.0 = 0.5
        self.assertEqual(coefficient_of_variation([1.0, 3.0]), 0.5)

    def test_compute_risk(self):
        # compute_risk(entropy, cv, ttl_var, burst_rate, flow_duration)
        
        # Perfectly normal traffic
        normal = compute_risk(entropy=5.0, cv=1.0, ttl_var=0, burst_rate=5, flow_duration=10)
        self.assertEqual(normal, 0.1)  # ttl_var < 2 adds 0.1
        
        # Extremely anomalous traffic
        # entropy > 7.5 (+0.2)
        # cv < 0.5 (+0.2)
        # ttl_var < 2 (+0.1)
        # burst_rate > 10 (+0.2)
        # flow_duration > 20 (+0.3)
        # Total = 1.0
        anomalous = compute_risk(entropy=8.0, cv=0.1, ttl_var=0, burst_rate=50, flow_duration=30)
        self.assertEqual(anomalous, 1.0)
        
        # Intermediate anomaly, score maxes out at 1.0
        maxed = compute_risk(entropy=8.0, cv=0.1, ttl_var=0, burst_rate=50, flow_duration=30)
        self.assertTrue(maxed <= 1.0)

if __name__ == '__main__':
    unittest.main()
