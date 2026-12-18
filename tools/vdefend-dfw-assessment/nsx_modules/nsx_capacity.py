'''This module has methods related to retrieving NSX Capacity and Usage '''
__version__ = 1.0
__author__ = "Harikrishnan T"

import requests,pandas,sys,json
from tabulate import tabulate
from tqdm import tqdm

class NsxCapacity:
    def __init__ (self, url, headers, cookie):
        self._url = url
        self.headers = headers
        self.cookie = cookie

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
        if response:
            for each_item in tqdm(response.json().get("capacity_usage", []), desc="Exporting vDefend Capacity Usage Information....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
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