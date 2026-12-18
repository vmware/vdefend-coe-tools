'''This module has methods related to GM NSX Exclusion Lists '''
__version__ = 1.0
__author__ = "Harikrishnan T"

import requests, pandas, time
from tqdm import tqdm

class GmNsxExcludeList:
    def __init__(self, url, headers, cookie):
        self._url = url
        self.headers = headers
        self.cookie = cookie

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
