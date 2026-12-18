'''This module has methods to retrieve Local domains (Regions) pushed from the GM'''
__version__ = 1.1
__author__ = "Harikrishnan T"

import requests, pandas, json
from tqdm import tqdm

class NsxDomain:
    api_counter = 0
    def __init__ (self, url, headers, cookie):
        self._url = url
        self.headers = headers
        self.cookie = cookie

    def get_domains(self):
        '''Class method to retrieve all regions (domains) in the default space'''
        # Domains are regions added by the Global manager under Inventory. It's an API location where objects are stored
        self.list_all_domains = []
        self.dict_domain_id_name = {}
        cursor_value = ""
        while True:
            response = requests.get(self._url + "/policy/api/v1/global-infra/domains", headers=self.headers, params={"cursor" : cursor_value}, cookies=self.cookie, verify=False)            
            NsxDomain.api_counter += 1
            if response:
                response_body = response.json()
                for each in tqdm(response_body.get("results", []), desc="Initializing Domains....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
                    self.list_all_domains.append(each)
                    self.dict_domain_id_name.update(
                        {
                            each.get("id", "None") : each.get("display_name", "None")
                        }
                    )
                cursor_value = response_body.get("cursor", "")
                if not cursor_value:
                    break
            else: #In non-Federated environments, the reponse will be False (404)
                dict_skipped_settings = {
                    "Object" : ["NSX Domain API"],
                    "Name" : ["Domain"],
                    "ID" : ["/policy/api/v1/global-infra/domains"],
                    "Setting" : ["Enumarate API response"],
                    "Json_body" : [json.dumps(response.json(), indent=4)]
                }        
                df_skipped_settings = pandas.DataFrame(dict_skipped_settings)
                df_skipped_settings.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
                break
        print()