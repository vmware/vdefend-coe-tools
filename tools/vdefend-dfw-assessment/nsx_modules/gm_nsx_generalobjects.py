'''This module has methods related to GM NSX Exclusion Lists '''
__version__ = 1.1
__author__ = "Harikrishnan T"

import requests, pandas, time
from tqdm import tqdm
from datetime import datetime

class GmNsxGeneral:
    api_counter = 0
    def __init__(self, url, headers, cookie):
        self._url = url
        self.headers = headers
        self.cookie = cookie

    def get_nsx_version(self):
        response = requests.get(self._url + "/api/v1/ui-controller/clusters-node-aggregate-info", headers=self.headers, cookies=self.cookie, verify=False)
        GmNsxGeneral.api_counter += 1
        if response:
            try:
                self.nsx_version = response.json().get("management_cluster", [{}])[0].get("node_status", {}).get("version", "UNKNOWN")
            except:
                self.nsx_version = input('\033[93m' + "NSX Version Lookup failed. Please enter NSX Version: " + '\033[0m')
            if self.nsx_version == "UNKNOWN":
                self.nsx_version = input('\033[93m' + "NSX Version Lookup failed. Please enter NSX Version: " + '\033[0m')
        else:
            self.nsx_version = input('\033[93m' + "NSX Version Lookup failed. Please enter NSX Version: " + '\033[0m')
        print()

    def get_nsx_form_factor(self):
        response = requests.get(self._url + "/api/v1/ui-controller/clusters-node-aggregate-info", headers=self.headers, cookies=self.cookie, verify=False)
        GmNsxGeneral.api_counter += 1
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
                print('\033[93m' + "NSX Form factor Lookup failed. Please enter the Form factor (SMALL/MEDIUM/LARGE/EXTRA_LARGE): " + '\033[0m')
                self.nsx_form_factor = input()
        else:
            print('\033[93m' + "NSX Form factor Lookup failed. Please enter the Form factor (SMALL/MEDIUM/LARGE/EXTRA_LARGE): " + '\033[0m')
            self.nsx_form_factor = input()

    def get_cluster_info(self):
        self.cluster_members = []
        response = requests.get(self._url + "/api/v1/cluster/api-virtual-ip", headers=self.headers, cookies=self.cookie, verify=False)
        GmNsxGeneral.api_counter += 1
        if response:
            self.cluster_members.append(response.json().get("ip_address", "NONE") + " (CLUSTER_VIP)")
        response2 = requests.get(self._url + "/api/v1/cluster", headers=self.headers, cookies=self.cookie, verify=False)
        GmNsxGeneral.api_counter += 1
        if response2:
           self.cluster_members.extend([each_node.get("fqdn", "UNKNOWN") for each_node in response2.json().get("nodes", [])])

    def get_federation_info(self):
        response = requests.get(self._url + "/global-manager/api/v1/global-infra/global-managers", headers=self.headers, cookies=self.cookie, verify=False)
        GmNsxGeneral.api_counter += 1
        if response:
           self.global_mgr = "\n".join([each_gm.get("display_name", "UNKNOWN") + " (ACTIVE)" if each_gm.get("mode", "UNKNOWN") == "ACTIVE" else each_gm.get("display_name", "UNKNOWN") + " (STAND-BY)" for each_gm in response.json().get("results", [])])
        else:
            self.global_mgr = "NOT AVAILABLE"
        #Get Federation Sites
        response = requests.get(self._url + "/global-manager/api/v1/global-infra/federation-config", headers=self.headers, cookies=self.cookie, verify=False)
        GmNsxGeneral.api_counter += 1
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

    def export_global_exclude_list(self, dict_gm_groups_path_name):           
        dict_csv_headers = {
                "Name" : [],
                "Members" : []
            }        
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_ExcludeList_{self._url[len('https://'):]}.csv", header=True, index=False)

        for each_item in tqdm(range(1), desc="Exporting Global Exclude Lists....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            time.sleep(2)
            response = requests.get(self._url + "/global-manager/api/v1/global-infra/settings/firewall/security/exclude-list", headers=self.headers, cookies=self.cookie, verify=False)
            GmNsxGeneral.api_counter += 1
            list_groups = []
            if response:
                for each_grp in response.json().get("members", []):
                    list_groups.append(dict_gm_groups_path_name.get(each_grp, each_grp) + " | " + each_grp)
                dict_excludelist = {
                    "Name" : [response.json().get("display_name", "Exclude-List")],
                    "Members" : ["\n".join(list_groups)]
                }        
                df_excludelist = pandas.DataFrame(dict_excludelist)
                df_excludelist.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_ExcludeList_{self._url[len('https://'):]}.csv", header=True, index=False)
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
            response = requests.get(self._url + "/global-manager/api/v1/global-infra/full-sync-states", headers=self.headers, cookies=self.cookie, verify=False)
            GmNsxGeneral.api_counter += 1
            if response:
                for each_sync_state in response.json().get("results", []):
                    dict_sync_state = {
                    "Name" : [each_sync_state.get("display_name", "SYNC_LM")],
                    "Resource Type" : [each_sync_state.get("resource_type", "FullSyncState")],
                    "Last Update Time" :[datetime.fromtimestamp(each_sync_state.get("last_upate_time", 0)/1000)],
                    "Last Sync Status" : [each_sync_state.get("last_completed_stage", "UNKNOWN")]
                    }        
                    df_csv_headers = pandas.DataFrame(dict_sync_state)
                    df_csv_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_GM2LM_Sync_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
        print()