import unittest
import assessment_coverage
class CoverageTests(unittest.TestCase):
    def test_current_scope_only_and_unfinished_coverage(self):
        caps=[{'name':name,'available':True,'scopePermitted':name!='lab_sqlmap'}for name in ['lab_nmap','lab_zap','lab_sqlmap']]
        result=assessment_coverage.summarize({'scopeId':'new'},caps,[{'scopeId':'old','tool':'lab_zap','status':'complete','id':'old'},{'scopeId':'new','tool':'lab_nmap','status':'complete','id':'new'}])
        self.assertEqual((result['completed'],result['pending']),(1,1))
        self.assertEqual(result['tools'][1]['status'],'pending')
        self.assertEqual(result['phases'][-1]['status'],'not_authorized')

    def test_unavailable_authorized_tool_remains_incomplete(self):
        result=assessment_coverage.summarize({'scopeId':'new'},[{'name':'lab_zap','available':False,'scopePermitted':True}],[])
        self.assertEqual(result['pending'],1)
        self.assertEqual(result['phases'][3]['status'],'needs_review')
