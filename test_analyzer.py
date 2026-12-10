import unittest
from pathlib import Path
from email_analyzer import assess, read_eml

class AnalyzerTests(unittest.TestCase):
    def test_low(self):
        self.assertEqual(assess({'SPF':'pass','DKIM':'pass','From':'a@example.com','BodyLinkDomain':'portal.example.com'})[:2],(0,'Low'))
    def test_high(self):
        self.assertGreaterEqual(assess({'SPF':'fail','DKIM':'fail','Subject':'Urgent','BodyLinkDomain':'check.invalid'})[0],7)
    def test_mismatch(self):
        self.assertIn('Reply-To domain mismatch',assess({'From':'a@example.com','ReplyTo':'b@example.net'})[2])
    def test_raw(self):
        row=read_eml(Path(__file__).with_name('sample.eml'))
        self.assertEqual(row['SPF'],'fail')
        self.assertIn('account-check.invalid',row['BodyLinkDomain'])
        self.assertTrue(row['Received'])
if __name__=='__main__': unittest.main()
