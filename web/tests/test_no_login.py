"""No login: dashboard and APIs available directly; reject cross-site browser mutations."""
import unittest
from fastapi.testclient import TestClient
from web import server


class NoLoginTests(unittest.TestCase):
    def setUp(self):
        self.client=TestClient(server.app)
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None,None,None)

    def test_dashboard_and_static_assets_load_without_credentials(self):
        page=self.client.get('/',follow_redirects=False)
        self.assertEqual(page.status_code,200)
        self.assertIn('REA',page.text)
        self.assertNotIn('id="authOverlay"',page.text)
        self.assertNotIn('/logout',page.text)
        self.assertEqual(self.client.get('/static/app.js').status_code,200)
        self.assertEqual(self.client.get('/static/styles.css').status_code,200)

    def test_login_and_logout_endpoints_removed(self):
        self.assertEqual(self.client.get('/login').status_code,404)
        self.assertEqual(self.client.post('/login',data={'access_token':'anything'}).status_code,404)
        self.assertEqual(self.client.post('/logout').status_code,404)

    def test_health_api_does_not_require_token(self):
        r=self.client.get('/api/health',follow_redirects=False)
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json()['version'],'0.3.5-no-login')
        self.assertNotIn('set-cookie',r.headers)

    def test_cross_site_mutation_is_rejected_even_without_login(self):
        for headers in ({'Origin':'https://evil.example'}, {'Sec-Fetch-Site':'cross-site'}):
            response=self.client.post('/api/jobs',json={'kind':'export_source'},headers=headers)
            self.assertEqual(response.status_code,403,response.text)

    def test_same_origin_requests_are_not_blocked(self):
        r=self.client.post('/api/jobs',json={'kind':'unknown'},headers={'Origin':'http://testserver'})
        self.assertEqual(r.status_code,400) # request reaches input validation

if __name__=='__main__':unittest.main()