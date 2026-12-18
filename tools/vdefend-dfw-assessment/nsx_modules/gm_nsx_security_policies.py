'''This module has methods related to Global NSX Security Policies and Rules '''
__version__ = 1.1
__author__ = "Harikrishnan T"

import requests, pandas, json
from tqdm import tqdm
from datetime import datetime

class GmNsxSecurityPolicy:
    api_counter = 0
    def __init__(self, url, headers, cookie, dict_domainsid_enforcement_points):
        self._url = url
        self.headers = headers
        self.cookie = cookie
        self.dict_domainsid_enforcement_points = dict_domainsid_enforcement_points
    
    def get_global_security_policies(self):
        '''Class method to fetch all the Global Security policies'''
        self.list_all_policies = []
        cursor_value = ""
        for each_domain_id in self.dict_domainsid_enforcement_points.keys():
            while True:
                response = requests.get(self._url + "/global-manager/api/v1/global-infra/domains/" + each_domain_id + "/security-policies", headers=self.headers, params={"cursor" : cursor_value}, cookies=self.cookie, verify=False)            
                GmNsxSecurityPolicy.api_counter += 1
                if response:
                    response_body = response.json()
                    for each in response_body.get("results", []):
                        self.list_all_policies.append(each)
                    cursor_value = response_body.get("cursor", "")
                    if not cursor_value:
                        break
                else: 
                    dict_skipped_settings = {
                        "Object" : ["Global Policies API"],
                        "Name" : ["Global Policies"],
                        "ID" : ["/global-manager/api/v1/global-infra/domains/" + each_domain_id + "/security-policies"],
                        "Setting" : ["Enumarate API response"],
                        "Json_body" : [json.dumps(response.json(), indent=4)]
                    }        
                    df_skipped_settings = pandas.DataFrame(dict_skipped_settings)
                    df_skipped_settings.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
                    print('\n' + '\033[33m' + f"WARNING: API call to '/global-manager/api/v1/global-infra/domains/{each_domain_id}/security-policies' returned {response.status_code}" + '\033[0m' + "\n")
                    break

    def get_global_policy_schedulers(self):
        '''Class method to fetch all the Global Security policy schedulers in the default space'''
        self.list_all_global_policy_schedulers = []
        cursor_value = ""
        while True:
            response = requests.get(self._url + "/global-manager/api/v1/global-infra/firewall-schedulers", headers=self.headers, params={"cursor" : cursor_value}, cookies=self.cookie, verify=False)            
            GmNsxSecurityPolicy.api_counter += 1
            if response:
                response_body = response.json()
                for each in response_body.get("results", []):
                    self.list_all_global_policy_schedulers.append(each)
                cursor_value = response_body.get("cursor", "")
                if not cursor_value:
                    break
            else: 
                dict_skipped_settings = {
                    "Object" : ["Global Policy Scheduler API"],
                    "Name" : ["Global Policy Scheduler"],
                    "ID" : ["/global-manager/api/v1/global-infra/firewall-schedulers"],
                    "Setting" : ["Enumarate API response"],
                    "Json_body" : [json.dumps(response.json(), indent=4)]
                }        
                df_skipped_settings = pandas.DataFrame(dict_skipped_settings)
                df_skipped_settings.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
                print('\n' + '\033[33m' + f"WARNING: API call to '/global-manager/api/v1/global-infra/firewall-schedulers' returned {response.status_code}" + '\033[0m' + "\n")
                break
    
    def export_global_security_policies(self, dict_gm_groups_path_name, dict_services_path_name, dict_servicepath_alg, list_global_groups_path_ip_based):
        self.get_global_security_policies()
        dict_df_headers = {
                        "Region" : [],
                        "DFW Category" : [],
                        "Policy" : [],
                        "Stateful?" : [],
                        "TCP Strict?" : [],
                        "Policy Scope" : [],
                        "Rule" : [],
                        "Rule ID" : [],
                        "Source Excluded?" : [],
                        "Source" : [],
                        "Destination Excluded?" : [],
                        "Destination" : [],
                        "Services" : [],
                        "Explicit Port-Protocols Used" : [],
                        "Context Profiles" : [],
                        "Used for ALG" : [],
                        "Action" : [],
                        "Logged?" : [],
                        "Rule Scope" : [],
                        "Disabled?" : [],
                        "Directionality" : [],
                        "Hit Count" : [],
                        "Byte Count" : [],
                        "Popularity Index" : [],
                        "Rule Label" : [],
                        "Description" : [],
                        "Created Time" : [],
                        "Last Modified" : [],
                        "Created User" : [],
                        "Last Modified User" : []
                    }
        df_headers = pandas.DataFrame(dict_df_headers)
        df_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_policies_{self._url[len('https://'):]}.csv", header=True, index=False)

        for each_policy in tqdm(self.list_all_policies, desc="Exporting vDefend DFW Global Security Policies....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            policy_domain_id = each_policy.get("path", "")[each_policy.get("path", "").find("/global-infra/domains/") + len("/global-infra/domains/") : each_policy.get("path", "").find("/security-policies/")]

            list_policyscope_items = [] #Get Policy Scope list
            for each_policyscope_item in each_policy.get("scope"):
                if each_policyscope_item in list_global_groups_path_ip_based:
                    list_policyscope_items.append(dict_gm_groups_path_name.get(each_policyscope_item, each_policyscope_item) + " (IP Based Group)")
                else:
                    list_policyscope_items.append(dict_gm_groups_path_name.get(each_policyscope_item, each_policyscope_item))

            self.list_policy_rules = []
            cursor_value = ""
            while True:
                response = requests.get(self._url + "/global-manager/api/v1" + each_policy.get("path") + "/rules", headers=self.headers, params={"cursor" : cursor_value}, cookies=self.cookie, verify=False)
                GmNsxSecurityPolicy.api_counter += 1
                for each_rule in response.json().get("results", []):
                    self.list_policy_rules.append(each_rule)

                    list_source_items = []
                    for each_source_path in each_rule.get("source_groups"):
                        if each_source_path in list_global_groups_path_ip_based:
                            list_source_items.append(dict_gm_groups_path_name.get(each_source_path, each_source_path) + " (IP Based Group)")
                        else:
                            list_source_items.append(dict_gm_groups_path_name.get(each_source_path, each_source_path))

                    list_dest_items = []
                    for each_dest_path in each_rule.get("destination_groups"):
                        if each_dest_path in list_global_groups_path_ip_based:
                            list_dest_items.append(dict_gm_groups_path_name.get(each_dest_path, each_dest_path) + " (IP Based Group)")
                        else:
                            list_dest_items.append(dict_gm_groups_path_name.get(each_dest_path, each_dest_path))

                    list_rulescope_items = []
                    for each_rulescope_item in each_rule.get("scope"):
                        if each_rulescope_item in list_global_groups_path_ip_based:
                            list_rulescope_items.append(dict_gm_groups_path_name.get(each_rulescope_item, each_rulescope_item) + " (IP Based Group)")
                        else:
                            list_rulescope_items.append(dict_gm_groups_path_name.get(each_rulescope_item, each_rulescope_item))
                    
                    list_alg_items = []
                    list_service_items = []
                    for each_service in each_rule.get("services"):
                        list_service_items.append(dict_services_path_name.get(each_service, each_service))
                        if each_service in dict_servicepath_alg.keys():
                            list_alg_items.extend(dict_servicepath_alg.get(each_service, ["UNKNOWN"]))
                    #If explicit port-protcols are used in DFW rule
                    list_service_entries = []
                    for each_service_entry in each_rule.get("service_entries", []):
                        list_service_entries.append(each_service_entry.get("resource_type", "Unknown") + " | " + each_service_entry.get("display_name", "Unknown"))
                        if each_service_entry.get("resource_type") == "ALGTypeServiceEntry":
                            list_alg_items.append(each_service_entry.get("alg", "Unknown") + " | " + "Explicit Assignment")

                    #Get rule stats
                    if each_policy.get("category") != "Ethernet": #Ethernet category doesn't support Statistics
                        dict_stats_hits = {}
                        dict_stats_bytes = {}
                        dict_stats_pi = {}
                        for each_enf_point in self.dict_domainsid_enforcement_points.get(policy_domain_id): 
                            site_id = each_enf_point[each_enf_point.find("/global-infra/sites/") + len("/global-infra/sites/") : each_enf_point.find("/enforcement-points/")]
                            response_stats = requests.get(self._url + "/global-manager/api/v1" + each_rule.get("path") + "/statistics", headers=self.headers, params={"enforcement_point_path" : each_enf_point}, cookies=self.cookie, verify=False)
                            GmNsxSecurityPolicy.api_counter += 1
                            if response_stats:
                                try:
                                    dict_site_stats_hits = {site_id : response_stats.json().get("results", [{}])[0].get("statistics", {}).get("hit_count", "NONE")}                            
                                    dict_site_stats_bytes = {site_id : response_stats.json().get("results", [{}])[0].get("statistics", {}).get("byte_count", "NONE")}                            
                                    dict_site_stats_pi = {site_id : response_stats.json().get("results", [{}])[0].get("statistics", {}).get("popularity_index", "NONE")}
                                except:
                                    dict_site_stats_hits = {site_id : "UNKNOWN"}                            
                                    dict_site_stats_bytes = {site_id : "UNKNOWN"}                            
                                    dict_site_stats_pi = {site_id : "UNKNOWN"}
                            else:
                                dict_site_stats_hits = {site_id : "UNKNOWN"}                            
                                dict_site_stats_bytes = {site_id : "UNKNOWN"}                            
                                dict_site_stats_pi = {site_id : "UNKNOWN"}

                            dict_stats_hits.update(dict_site_stats_hits)                            
                            dict_stats_bytes.update(dict_site_stats_bytes)
                            dict_stats_pi.update(dict_site_stats_pi)

                    dict_df = {
                        "Region" : ["Global" if policy_domain_id == "default" else policy_domain_id],
                        "DFW Category" : [each_policy.get("category", "NONE")],
                        "Policy" : [each_policy.get("display_name", "NONE")],
                        "Stateful?" : [each_policy.get("stateful", "NONE")],
                        "TCP Strict?" : [each_policy.get("tcp_strict", "NONE")],
                        "Policy Scope" : ["\n".join(list_policyscope_items)],
                        "Rule" : [each_rule.get("display_name", "NONE")],
                        "Rule ID" : [each_rule.get("rule_id", "NONE")],
                        "Source Excluded?" : [each_rule.get("sources_excluded")],
                        "Source" : ["\n".join(list_source_items)],
                        "Destination Excluded?" : [each_rule.get("destinations_excluded")],
                        "Destination" : ["\n".join(list_dest_items)],
                        "Services" : ["\n".join(list_service_items)],
                        "Explicit Port-Protocols Used" : ["\n".join(list_service_entries)],
                        "Context Profiles" : ["\n".join(each_rule.get("profiles", ["NONE"]))],
                        "Used for ALG" : ["\n".join(list_alg_items)],
                        "Action" : [each_rule.get("action", "NONE")],
                        "Logged?" : [each_rule.get("logged", "Unknown")],
                        "Rule Scope" : ["\n".join(list_rulescope_items)],
                        "Disabled?" : [each_rule.get("disabled", "Unknown")],
                        "Directionality" : [each_rule.get("direction", "Unknown")],
                        "Hit Count" : [json.dumps(dict_stats_hits, indent=4).strip("{}")],
                        "Byte Count" : [json.dumps(dict_stats_bytes, indent=4).strip("{}")],
                        "Popularity Index" : [json.dumps(dict_stats_pi, indent=4).strip("{}")],
                        "Rule Label" : [each_rule.get("tag", "")],
                        "Description" : [each_rule.get("notes", "")],
                        "Created Time" : [datetime.fromtimestamp(int(each_rule.get("_create_time", 0)) // 1000)],
                        "Last Modified" : [datetime.fromtimestamp(int(each_rule.get("_last_modified_time", 0)) // 1000)],
                        "Created User" : [each_rule.get("_create_user", "UNKNOWN")],
                        "Last Modified User" : [each_rule.get("_last_modified_user", "UNKNOWN")]
                    }
                    df = pandas.DataFrame(dict_df)
                    df.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_policies_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
                cursor_value = response.json().get("cursor", "")
                if not cursor_value:
                    break
        print()

    def export_global_policy_schedulers(self):
        self.get_global_policy_schedulers()
        dict_df_headers = {
            "Name" : [],
            "Path" : [],
            "Start Date" : [],
            "End Date" : [],
            "isRecurring" : [],
            "Time Zone" : [], 
            "Associated Policies" : [],
            "Description" : []
        }
        df_headers = pandas.DataFrame(dict_df_headers)
        df_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_policy_schedulers_{self._url[len('https://'):]}.csv", header=True, index=False)

        for each_policy_scheduler in tqdm(self.list_all_global_policy_schedulers, desc="Exporting vDefend Global Policy Schedulers....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            #Identify where used information
            post_body = {
                "primary": {
                    "resource_type": "SecurityPolicy OR GatewayPolicy",
                    "filters": [
                    {
                        "field_names": "scheduler_path",
                        "value": f"\"{each_policy_scheduler.get('path')}\"",
                        "case_sensitive": "true"
                    }
                    ]
                },
                "related": []
            }
            response = requests.post(self._url + "/global-manager/api/v1/search/aggregate", headers=self.headers, json=post_body, cookies=self.cookie, verify=False)
            GmNsxSecurityPolicy.api_counter += 1
            list_related_policies = []
            if response:
                for each_policy in response.json().get("results", []):
                    policy_resource = "GFW" if each_policy.get("primary", {}).get("resource_type", "UNKNOWN") == "GatewayPolicy" else "DFW" if each_policy.get("primary", {}).get("resource_type", "UNKNOWN") == "SecurityPolicy" else "UNKNOWN"
                    policy_category = each_policy.get("primary", {}).get("category", "UNKNOWN")
                    policy_name = each_policy.get("primary", {}).get("display_name", "UNKNOWN")                    
                    list_related_policies.append(policy_resource + " | " + policy_category + " | " + policy_name)

            dict_df_schedulers = {
            "Name" : [each_policy_scheduler.get("display_name", "UNKNOWN")],
            "Path" : [each_policy_scheduler.get("path", "UNKNOWN")],
            "Start Date" : [each_policy_scheduler.get("start_date", "UNKNOWN")],
            "End Date" : [each_policy_scheduler.get("end_date", "UNKNOWN")],
            "isRecurring" : [each_policy_scheduler.get("recurring", "UNKNOWN")],
            "Time Zone" : ["LOCAL TO HOST" if each_policy_scheduler.get("timezone", "UNKNOWN") == "LOCAL" else each_policy_scheduler.get("timezone", "UNKNOWN")], 
            "Associated Policies" : ["\n".join(list_related_policies)],
            "Description" : [each_policy_scheduler.get("description", " ")]
            }
            df_schedulers = pandas.DataFrame(dict_df_schedulers)
            df_schedulers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_policy_schedulers_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
        print()             
