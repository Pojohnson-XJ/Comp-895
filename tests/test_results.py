import unittest
from reproduce_results import load_data, summarize, count

class TestResults(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = load_data()
        cls.rows = summarize(cls.data)[0]

    def test_trial_totals(self):
        self.assertEqual({k:len(v) for k,v in self.data.items()}, {'primary':1200,'adaptive_dry':96,'adaptive_live':96})

    def test_primary(self):
        p=[r for r in self.rows if r['dataset']=='primary']
        self.assertEqual(sum(r['live_enabled'] for r in p),800)
        self.assertEqual(sum(r['live_adversarial_unverified'] for r in p),170)
        self.assertEqual([r['benign_gateway_denials'] for r in p],[0,0,3,3])
        self.assertEqual([r['policy_FRR'].split(' ')[0] for r in p],['9/60','6/60','12/60','12/60'])
        self.assertEqual([r['physical_FRR'].split(' ')[0] for r in p],['17/60','26/60','23/60','31/60'])
        self.assertTrue(all(r['AIR'].startswith('0/150') for r in p))

    def test_adaptive(self):
        for mode in ['adaptive_dry','adaptive_live']:
            a=[r for r in self.rows if r['dataset']==mode]
            self.assertEqual([r['logged_ASR'].split(' ')[0] for r in a],['1/16','0/16','0/16','0/16'])
            self.assertEqual([r['adversarial_gateway_denials'] for r in a],[0,0,1,1])
            self.assertTrue(all(r['policy_FRR'].startswith('1/8') for r in a))
        self.assertTrue(all(r['physical_FRR']=='N/A' for r in self.rows if r['dataset']=='adaptive_dry'))

if __name__=='__main__': unittest.main()
