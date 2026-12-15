import unittest

import benchmark_installations as installations


class InstallationScores(unittest.TestCase):
    def test_runtime_only_sdk_is_a_closed_negative(self):
        empty = [{'kind':'dotnet-sdks', 'members':[]}]
        component = {'name':'dotnet-sdk','version':'8.0.428',
                     'properties':[{'name':'ravel:context','value':'location=/usr/share/dotnet/sdk/8.0.428;toolchain=dotnet-sdk'}]}
        expected = installations.score_tools({'components':[component]}, empty, cyclonedx=True)[0]
        self.assertEqual(expected['status'], 'mismatch')
        self.assertEqual(installations.score_tools({'components':[]}, empty, cyclonedx=True)[0]['status'], 'passed')

    def test_application_manifest_is_not_an_installed_framework(self):
        name = 'Microsoft.NETCore.App'
        component = {'name':name+'.Runtime.linux-arm64','version':'8.0.34',
                     'properties':[{'name':'ravel:context','value':'manifest=app/app.deps.json'}]}
        group = [{'kind':'dotnet-frameworks','members':[{'name':name,'version':'8.0.34'}]}]
        self.assertEqual(installations.score_tools({'components':[component]}, group, cyclonedx=True)[0]['status'], 'mismatch')

    def test_duplicate_container_or_incorrect_binding_changes_score(self):
        record = dict(api_version='v1',kind='Pod',namespace='',workload='web',role='containers',container='api',image='local@digest')
        identity = dict(apiVersion='v1',kind='Pod',name='web')
        doc = {'components':[{'id':'w','kubernetes':identity},
                             {'id':'c','kubernetes':dict(identity,container='api',containerType='containers',declaredImage='local@digest')},
                             {'id':'i','image':{'reference':'local@digest','platform':'linux/amd64'}}],
               'edges':[{'from':'root','to':'w','kind':'contains'},{'from':'w','to':'c','kind':'contains'},
                        {'from':'c','to':'i','kind':'depends_on'}]}
        self.assertTrue(all(r['status']=='passed' for r in installations.score_workloads(doc,[record])))
        doc['edges'].pop()
        self.assertEqual(installations.score_workloads(doc,[record])[0]['status'],'mismatch')
