'''This module has methods related to NSX Exclusion Lists '''
__version__ = 1.1
__author__ = "Harikrishnan T"

import requests, pandas, time
from datetime import datetime
from tqdm import tqdm

class NsxDfwGeneral:
    api_counter = 0
    def __init__(self, url, headers, cookie):
        self._url = url
        self.headers = headers
        self.cookie = cookie

    def get_nsx_version(self):
        response = requests.get(self._url + "/api/v1/ui-controller/clusters-node-aggregate-info", headers=self.headers, cookies=self.cookie, verify=False)
        NsxDfwGeneral.api_counter += 1
        if response:
            try:
                self.nsx_version = response.json().get("management_cluster", [{}])[0].get("node_status", {}).get("version", "UNKNOWN")
            except:
                self.nsx_version = input('\n' + '\033[93m' + "NSX Version Lookup failed. Please enter NSX Version: " + '\033[0m')
            if self.nsx_version == "UNKNOWN":
                self.nsx_version = input('\n' + '\033[93m' + "NSX Version Lookup failed. Please enter NSX Version: " + '\033[0m')
        else:
            self.nsx_version = input('\n' + '\033[93m' + "NSX Version Lookup failed. Please enter NSX Version: " + '\033[0m')
        print()

    def get_nsx_form_factor(self):
        response = requests.get(self._url + "/api/v1/ui-controller/clusters-node-aggregate-info", headers=self.headers, cookies=self.cookie, verify=False)
        NsxDfwGeneral.api_counter += 1
        if response:
            try:
                nsx_mgr_cpu = response.json().get("management_cluster", [{}])[0].get("node_status", {}).get("system_status", {}).get("cpu_cores", "UNKNOWN")
            except:
                nsx_mgr_cpu = "UNKNOWN"
            if nsx_mgr_cpu == 4:
                self.nsx_form_factor = "SMALL"
            elif nsx_mgr_cpu == 6:
                self.nsx_form_factor = "MEDIUM"
            elif nsx_mgr_cpu == 12:
                self.nsx_form_factor = "LARGE"
            elif nsx_mgr_cpu == 24:
                self.nsx_form_factor = "EXTRA_LARGE"
            else:
                print('\n' + '\033[93m' + "NSX Form factor Lookup failed. Please enter the Form factor (SMALL/MEDIUM/LARGE/EXTRA_LARGE): " + '\033[0m')
                self.nsx_form_factor = input()
        else:
            print('\n' + '\033[93m' + "NSX Form factor Lookup failed. Please enter the Form factor (SMALL/MEDIUM/LARGE/EXTRA_LARGE): " + '\033[0m')
            self.nsx_form_factor = input()

    def get_cluster_info(self):
        self.cluster_members = []
        response = requests.get(self._url + "/api/v1/cluster/api-virtual-ip", headers=self.headers, cookies=self.cookie, verify=False)
        NsxDfwGeneral.api_counter += 1
        if response:
            self.cluster_members.append(response.json().get("ip_address", "NONE") + " (CLUSTER_VIP)")
        response2 = requests.get(self._url + "/api/v1/cluster", headers=self.headers, cookies=self.cookie, verify=False)
        NsxDfwGeneral.api_counter += 1
        if response2:
           self.cluster_members.extend([each_node.get("fqdn", "UNKNOWN") for each_node in response2.json().get("nodes", [])])

    def get_federation_info(self):
        response = requests.get(self._url + "/policy/api/v1/global-infra/global-managers", headers=self.headers, cookies=self.cookie, verify=False)
        NsxDfwGeneral.api_counter += 1
        if response:
           self.global_mgr = "\n".join([each_gm.get("display_name", "UNKNOWN") + " (ACTIVE)" if each_gm.get("mode", "UNKNOWN") == "ACTIVE" else each_gm.get("display_name", "UNKNOWN") + " (STAND-BY)" for each_gm in response.json().get("results", [])])
        else:
            self.global_mgr = "NOT AVAILABLE"
        #Get Federation Sites
        response = requests.get(self._url + "/policy/api/v1/global-infra/federation-config", headers=self.headers, cookies=self.cookie, verify=False)
        NsxDfwGeneral.api_counter += 1
        if response:
           self.fed_sites = "\n".join([each_site.get("site_path", "UNKNOWN") for each_site in response.json().get("site_config", [])])
        else:
            self.fed_sites = "NOT AVAILABLE"

    def export_general(self):
        dict_csv_headers = {
                "Item" : [],
                "Value" : []
        }        
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_General_{self._url[len('https://'):]}.csv", header=True, index=False)

        dict_general = {
            "Connected NSX Manager" : self._url[len("https://"):],
            "NSX Version" : self.nsx_version,
            "NSX Form factor" : self.nsx_form_factor,
            "Cluster Members" : "\n".join(self.cluster_members),
            "Global Manager" : self.global_mgr,
            "Associated Federation Sites" : self.fed_sites
        }
        for each_item_key, each_item_value in tqdm(dict_general.items(), desc="Exporting vDefend General Info....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            dict_df_general = {
                "Item" : [each_item_key],
                "Value" : [each_item_value]
            }
            df_general = pandas.DataFrame(dict_df_general)
            df_general.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_General_{self._url[len('https://'):]}.csv", header=False, index=False, mode="a")
        print()

    def export_exclude_list(self, dict_groups_path_name, dict_gm_groups_path_name):           
        dict_csv_headers = {
                "Name" : [],
                "Local Members" : [],
                "Global Members" : []
            }        
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_ExcludeList_{self._url[len('https://'):]}.csv", header=True, index=False)

        for each_item in tqdm(range(1), desc="Exporting vDefend DFW Exclusion List....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            time.sleep(2)
            response = requests.get(self._url + "/policy/api/v1/infra/settings/firewall/security/exclude-list?system_owned=true", headers=self.headers, cookies=self.cookie, verify=False)
            NsxDfwGeneral.api_counter += 1
            list_local_groups = []
            if response:
                for each_grp in response.json().get("members", []):
                    list_local_groups.append(dict_groups_path_name.get(each_grp, each_grp) + " | " + each_grp)

            response2 = requests.get(self._url + "/policy/api/v1/global-infra/settings/firewall/security/exclude-list?system_owned=true", headers=self.headers, cookies=self.cookie, verify=False)
            NsxDfwGeneral.api_counter += 1
            list_global_groups = []
            if response2:
                for each_grp2 in response2.json().get("members", []):
                    list_global_groups.append(dict_gm_groups_path_name.get(each_grp2, each_grp2) + " | " + each_grp2)
                
            dict_excludelist = {
                "Name" : [response.json().get("display_name", "Exclude-List")],
                "Local Members" : ["\n".join(list_local_groups) if list_local_groups else "NONE"],
                "Global Members" : ["\n".join(list_global_groups) if list_global_groups else "NONE"]
            }        
            df_excludelist = pandas.DataFrame(dict_excludelist)
            df_excludelist.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_ExcludeList_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
        print()
    
    def export_ip_reputation(self):
        dict_csv_headers = {
                "Name" : [],
                "Auto Download" : [],
                "Last Download" : [],
                "Download Frequency (Mins)" :[],
                "Last Download Status" : []
            }        
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_IP_Reputation_{self._url[len('https://'):]}.csv", header=True, index=False)

        for each_item in tqdm(range(1), desc="Exporting IP Reputation Sync State....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            time.sleep(2)
            response = requests.get(self._url + "/policy/api/v1/infra/firewall-ip-reputation-feed", headers=self.headers, cookies=self.cookie, verify=False)
            NsxDfwGeneral.api_counter += 1
            if response:
                dict_ip_reputation = {
                    "Name" : [response.json().get("firewall-ip-reputation-feed", "IP Reputation Feed")],
                    "Auto Download" : [response.json().get("enable_auto_download", "Unknown")],
                    "Last Download" : [datetime.fromtimestamp(response.json().get("last_feed_download", 0)/1000)],
                    "Download Frequency (Mins)" :[response.json().get("download_frequency_in_mins", "Unknown")],
                    "Last Download Status" : [response.json().get("download_status", "Unknown")]
                }        
                df_ip_reputation = pandas.DataFrame(dict_ip_reputation)
                df_ip_reputation.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_IP_Reputation_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
        print()

    def export_gm2lm_sync_state(self):
        dict_csv_headers = {
                "Name" : [],
                "Resource Type" : [],
                "Last Update Time" :[],
                "Last Sync Status" : []
            }        
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_GM2LM_Sync_{self._url[len('https://'):]}.csv", header=True, index=False)

        for each_item in tqdm(range(1), desc="Exporting GM to LM Sync State (Federation)....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            time.sleep(2)
            response = requests.get(self._url + "/policy/api/v1/infra/full-sync-states", headers=self.headers, cookies=self.cookie, verify=False)
            NsxDfwGeneral.api_counter += 1
            if response:
                for each_sync_state in response.json().get("results", []):
                    dict_sync_state = {
                    "Name" : [each_sync_state.get("display_name", "GM-2-LM-FULL-SYNC")],
                    "Resource Type" : [each_sync_state.get("resource_type", "FullSyncState")],
                    "Last Update Time" :[datetime.fromtimestamp(each_sync_state.get("last_upate_time", 0)/1000)],
                    "Last Sync Status" : [each_sync_state.get("last_completed_stage", "UNKNOWN")]
                    }        
                    df_csv_headers = pandas.DataFrame(dict_sync_state)
                    df_csv_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_GM2LM_Sync_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
        print()

    def export_capacity_usage(self):
        dict_csv_headers = {
            "Name" : [],
            "Current Usage Count" : [],
            "Maximum Supported Count" : [],
            "Min Threshold Percentage" : [],
            "Max Threshold Percentage" : [],
            "Current Usage Percentage" : [],
            "Severity" : []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_Capacity_Usage_{self._url[len('https://'):]}.csv", header=True, index=False)
        
        response = requests.get(self._url + "/policy/api/v1/infra/capacity/dashboard/usage", headers=self.headers, cookies=self.cookie, verify=False)
        NsxDfwGeneral.api_counter += 1
        if response:
            for each_item in tqdm(response.json().get("capacity_usage", []), desc="Exporting vDefend Capacity Usage Information....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
                time.sleep(0.5)
                dict_df_capacity_usage = {
                    "Name" : [each_item.get("display_name", "UNKNOWN")],
                    "Current Usage Count" : [each_item.get("current_usage_count", "UNKNOWN")],
                    "Maximum Supported Count" : [each_item.get("max_supported_count", "UNKNOWN")],
                    "Min Threshold Percentage" : [each_item.get("min_threshold_percentage", "UNKNOWN")],
                    "Max Threshold Percentage" : [each_item.get("max_threshold_percentage", "UNKNOWN")],
                    "Current Usage Percentage" : [each_item.get("current_usage_percentage", "UNKNOWN")],
                    "Severity" : [each_item.get("severity", "UNKNOWN")]
                }
                df_capacity_usage = pandas.DataFrame(dict_df_capacity_usage)
                df_capacity_usage.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_Capacity_Usage_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
        print()
    
    #Export Compliance Report
    def export_nsx_compliance(self):
        dict_df_headers = {
            "Non Compliance Code" : [],
            "Description" : [],
            "Compliance Standard" : [],
            "Resource Name" : [],
            "Resource Type" : [],
            "Affected Resources" : []
        }
        df_headers = pandas.DataFrame(dict_df_headers)
        df_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_compliance_{self._url[len('https://'):]}.csv", header=True, index=False)

        response = requests.get(self._url + "/policy/api/v1/compliance/status", headers=self.headers, cookies=self.cookie, verify=False) 
        NsxDfwGeneral.api_counter += 1
        if response:
            response_body = response.json()
            for each in tqdm(response_body.get("non_compliant_configs", []), desc="Exporting Non-Compliance Report....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
                dict_data_nc = {
                    "Non Compliance Code" : [str(each.get("non_compliance_code", "UNKNOWN"))],
                    "Description" : [each.get("description", "UNKNOWN")],
                    "Compliance Standard" : ["\n".join(each.get("compliance_names", []))],
                    "Resource Name" : [each.get("reported_by", {}).get("target_display_name", "UNKNOWN")],
                    "Resource Type" : [each.get("reported_by", {}).get("target_type", "UNKNOWN")],
                    "Affected Resources" : ["\n".join([each_affected_resource.get("target_display_name", "UNKNOWN") for each_affected_resource in each.get("affected_resources", [])])]
                }
                df_data_nc = pandas.DataFrame(dict_data_nc)
                df_data_nc.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_compliance_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
        print()