'''This module has methods related to NSX Exclusion Lists '''
__version__ = 1.0
__author__ = "Harikrishnan T"

import requests, pandas
from datetime import datetime

class NsxDfwGeneral:
    def __init__(self, url, headers, cookie):
        self._url = url
        self.headers = headers
        self.cookie = cookie

    def export_exclude_list(self, dict_groups_path_name, dict_gm_groups_path_name):           
        dict_csv_headers = {
                "Name" : [],
                "Local Members" : [],
                "Global Members" : []
            }        
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_ExcludeList_{self._url[len('https://'):]}.csv", header=True, index=False)

        response = requests.get(self._url + "/policy/api/v1/infra/settings/firewall/security/exclude-list?system_owned=true", headers=self.headers, cookies=self.cookie, verify=False)
        list_local_groups = []
        if response:
            for each_grp in response.json().get("members", []):
                list_local_groups.append(dict_groups_path_name.get(each_grp, each_grp) + " | " + each_grp)

        response2 = requests.get(self._url + "/policy/api/v1/global-infra/settings/firewall/security/exclude-list?system_owned=true", headers=self.headers, cookies=self.cookie, verify=False)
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

        response = requests.get(self._url + "/policy/api/v1/infra/firewall-ip-reputation-feed", headers=self.headers, cookies=self.cookie, verify=False)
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

