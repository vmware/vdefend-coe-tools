'''This module has methods related to NSX Services and Service Groups '''
__version__ = 1.1
__author__ = "Harikrishnan T"

import requests,pandas,sys,json
from tabulate import tabulate
from tqdm import tqdm

class NsxService:
    api_counter = 0
    def __init__ (self, url, headers, cookie):
        self._url = url
        self.headers = headers
        self.cookie = cookie

    def get_services(self):
        '''Class method to list all the Services in the default space'''
        self.list_all_services = []
        self.dict_services_path_name = {}
        cursor_value = ""
        while True:
            response = requests.get(self._url + "/policy/api/v1/infra/services", headers=self.headers, params={"cursor" : cursor_value}, cookies=self.cookie, verify=False)            
            NsxService.api_counter += 1
            if response:
                response_body = response.json()
                for each in response_body.get("results", []):
                    self.list_all_services.append(each)
                    self.dict_services_path_name.update(
                        {
                            each.get("path", "None") : each.get("display_name", "None")
                        }
                    )
                cursor_value = response_body.get("cursor", "")
                if not cursor_value:
                    break
            else: 
                dict_skipped_settings = {
                    "Object" : ["NSX Services API"],
                    "Name" : ["Local Services"],
                    "ID" : ["/policy/api/v1/infra/services"],
                    "Setting" : ["Enumerate API response"],
                    "Json_body" : [json.dumps(response.json(), indent=4)]
                }        
                df_skipped_settings = pandas.DataFrame(dict_skipped_settings)
                df_skipped_settings.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
                print('\n' + '\033[33m' + f"WARNING: API call to '/policy/api/v1/infra/services' returned {response.status_code}" + '\033[0m' + "\n")
                break

    def get_global_services(self):
        '''Class method to list all the Services in the default space'''
        self.list_all_global_services = []
        self.dict_global_services_path_name = {}
        self.dict_global_service_alg = {}
        cursor_value = ""
        while True:
            response = requests.get(self._url + "/policy/api/v1/global-infra/services", headers=self.headers, params={"cursor" : cursor_value}, cookies=self.cookie, verify=False)            
            NsxService.api_counter += 1
            if response:
                response_body = response.json()
                for each in response_body.get("results", []):
                    list_alg = []
                    self.list_all_global_services.append(each)
                    self.dict_global_services_path_name.update(
                        {
                            each.get("path", "None") : each.get("display_name", "None")
                        }
                    )
                    for service_entry in each.get("service_entries", []):
                        if service_entry.get("resource_type") == "ALGTypeServiceEntry":
                            list_alg.append(service_entry.get("alg", "Unknown") + " | " + service_entry.get("path", "Unknown"))
                    if list_alg:
                        self.dict_global_service_alg.update(
                            {
                                each.get("path", "None") : list_alg
                            }
                        )
                cursor_value = response_body.get("cursor", "")
                if not cursor_value:
                    break
            else: 
                dict_skipped_settings = {
                    "Object" : ["NSX Services API"],
                    "Name" : ["Global Services"],
                    "ID" : ["/policy/api/v1/global-infra/services"],
                    "Setting" : ["Enumerate API response"],
                    "Json_body" : [json.dumps(response.json(), indent=4)]
                }        
                df_skipped_settings = pandas.DataFrame(dict_skipped_settings)
                df_skipped_settings.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
                break
    
    def export_services(self):
        dict_df_headers = {
            "Name" : [],
            "Path" : [],
            "System Default" : [],
            "Service Entries" : [],
            "Parent Services" : [],
            "Child Services" : [],
            "ALGs" : [],
            "Where Used" : []
        }
        df_headers = pandas.DataFrame(dict_df_headers)
        df_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_services_{self._url[len('https://'):]}.csv", header=True, index=False)

        self.dict_servicepath_alg = {} #Create dict for service to ALG for use in DFW rules

        for each_service in tqdm(self.list_all_services, desc="Exporting vDefend Services....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            list_service_entries = []
            list_child_services = []
            list_alg = []
            for service_entry in each_service.get("service_entries", []):
                list_service_entries.append(service_entry.get("resource_type", "Unknown") + " | " + service_entry.get("display_name", "Unknown"))
                if service_entry.get("resource_type") == "NestedServiceServiceEntry":
                    list_child_services.append(service_entry.get("nested_service_path", "Unknown"))
                if service_entry.get("resource_type") == "ALGTypeServiceEntry":
                    list_alg.append(service_entry.get("alg", "Unknown") + " | " + service_entry.get("path", "Unknown"))
            #Get where used information
            post_body = {
                "primary": {
                    "resource_type": "Service",
                    "filters": [
                    {
                        "field_names": "path",
                        "value": f"\"{each_service.get('path')}\"",
                        "case_sensitive": "true"
                    }
                    ]
                },
                "related": [
                    {
                    "resource_type": "Rule",
                    "join_condition": "services:path",
                    "alias": "dfwRules"
                    },
                    {
                    "resource_type": "SecurityPolicy OR GatewayPolicy",
                    "join_condition": "path:$0.parent_path",
                    "alias": "dfwSections"
                    },
                    {
                    "resource_type": "IdsRule",
                    "join_condition": "services:path",
                    "alias": "idsRules"
                    },
                    {
                    "resource_type": "IdsSecurityPolicy",
                    "join_condition": "path:$2.parent_path",
                    "alias": "idsSections"
                    },
                    {
                    "resource_type": "TlsRule",
                    "join_condition": "services:path",
                    "alias": "tlsRules"
                    },
                    {
                    "resource_type": "TlsPolicy",
                    "join_condition": "path:$4.parent_path",
                    "alias": "tlsPolicy"
                    },
                    {
                    "resource_type": "RedirectionRule",
                    "join_condition": "services:path",
                    "alias": "RedirectionRules"
                    },
                    {
                    "resource_type": "RedirectionPolicy",
                    "join_condition": "path:$6.parent_path",
                    "alias": "RedirectionSections"
                    },
                    {
                    "resource_type": "Service",
                    "join_condition": "service_entries.nested_service_path:path",
                    "alias": "ParentService"
                    },
                    {
                    "resource_type": "SharedResource",
                    "join_condition": "resource_objects.resource_path:path",
                    "alias": "SharedResource"
                    },
                    {
                    "resource_type": "Share",
                    "join_condition": "path:$9.parent_path",
                    "alias": "Share"
                    },
                    {
                    "resource_type": "IdsGatewayPolicy",
                    "join_condition": "path:$2.parent_path",
                    "alias": "idpsGatewaySections",
                    "included_fields": "path,parent_path,display_name,id,resource_type"
                    }
                ]
            }
            response = requests.post(self._url + "/policy/api/v1/search/aggregate", headers=self.headers, json=post_body, cookies=self.cookie, verify=False)
            NsxService.api_counter += 1
            list_related = []
            list_parents = []
            if response:
                try:
                    response_body_related = response.json().get("results", [{}])[0].get("related", [])
                    for each in response_body_related:
                        if each.get("alias", "Unknown") == "dfwRules":
                            for each_rule in each.get("results", []):
                                if "/infra/domains/default/security-policies/" in each_rule.get("path", "Unknown"):
                                    list_related.append("DFW" + " | " + "Rule: " + each_rule.get("display_name", "Unknown") + " | " + "RuleID: " + str(each_rule.get("rule_id", "Unknown")))
                                if "/infra/domains/default/gateway-policies/" in each_rule.get("path", "Unknown"):
                                    list_related.append("GFW" + " | " + "Rule: " + each_rule.get("display_name", "Unknown") + " | " + "RuleID: " + str(each_rule.get("rule_id", "Unknown")))
                        if each.get("alias", "Unknown") == "idsRules":
                            for each_rule in each.get("results", []):
                                if "/infra/domains/default/intrusion-service-policies/" in each_rule.get("path", "Unknown"):
                                    list_related.append("D-IDPS" + " | " + "Rule: " + each_rule.get("display_name", "Unknown") + " | " + "RuleID: " + str(each_rule.get("rule_id", "Unknown")))
                                if "/infra/domains/default/intrusion-service-gateway-policies/" in each_rule.get("path", "Unknown"):
                                    list_related.append("G-IDPS" + " | " + "Rule: " + each_rule.get("display_name", "Unknown") + " | " + "RuleID: " + str(each_rule.get("rule_id", "Unknown")))              
                        if each.get("alias", "Unknown") == "tlsRules":
                            for each_rule in each.get("results", []):
                                list_related.append("TLS" + " | " + "Rule: " + each_rule.get("display_name", "Unknown") + " | " + "RuleID: " + str(each_rule.get("rule_id", "Unknown")))
                        if each.get("alias", "Unknown") == "ParentService":
                            for each_rule in each.get("results", []):
                                list_parents.append(each_rule.get("path", "Unknown"))
                        if each.get("alias", "Unknown") == "RedirectionRules":
                            if each.get("results", []):
                                list_related.append("Other | RedirectionRules")
                        if each.get("alias", "Unknown") == "SharedResource":
                            if each.get("results", []):
                                list_related.append("Other | SharedResource")
                        if each.get("alias", "Unknown") == "Share":
                            if each.get("results", []):
                                list_related.append("Other | Share")
                except:
                    list_related = ["FLAGGED_ITEM, See skipped settings sheet for more information"]
                    list_parents = ["UNKNOWN"]
                    dict_data_skipped_csv = {
                        "Object" : ["Service (Local)"],
                        "Name" : [each_service.get("display_name", "None")],
                        "ID" : [each_service.get("id", "None")],
                        "Setting" : ["Where Used Information"],
                        "Json_body" : [json.dumps(response.json(), indent=4)]
                    }        
                    df_dict_data_skipped_csv = pandas.DataFrame(dict_data_skipped_csv)
                    df_dict_data_skipped_csv.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, index=False, mode="a")

            dict_df_services = {
            "Name" : [each_service.get("display_name", "Unknown")],
            "Path" : [each_service.get("path", "Unknown")],
            "System Default" : [each_service.get("is_default", "Unknown")],
            "Service Entries" : ["\n".join(list_service_entries)],
            "Parent Services" : ["\n".join(list_parents)],
            "Child Services" : ["\n".join(list_child_services)],
            "ALGs" : ["\n".join(list_alg)],
            "Where Used" : ["\n".join(list_related)]
            }
            df_services = pandas.DataFrame(dict_df_services)
            df_services.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_services_{self._url[len('https://'):]}.csv", header=False, index=False, mode="a")

            #Create dict for service to ALG for use in DFW rules
            if list_alg:
                self.dict_servicepath_alg.update(
                    {
                        each_service.get("path", "Unknown") : list_alg
                    }
                )

        print()