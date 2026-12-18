'''This module has methods to retrieve GM sites and domains '''
__version__ = 1.1
__author__ = "Harikrishnan T"

import requests, pandas, json
from tqdm import tqdm

class GmNsxDomain():
    api_counter = 0
    def __init__ (self, url, headers, cookie):
        self._url = url
        self.headers = headers
        self.cookie = cookie

    def get_global_sites(self):
        '''Class method to retrieve all sites (locations) in the default space'''
        # Sites are locations (LMs) added to GM. Each site has an enforcement point which is needed to fetch the objects from the right location
        self.list_all_sites = []
        self.dict_sitesid_enforcement_points = {}
        cursor_value = ""
        while True:
            response = requests.get(self._url + "/global-manager/api/v1/global-infra/sites", headers=self.headers, params={"cursor" : cursor_value}, cookies=self.cookie, verify=False)            
            GmNsxDomain.api_counter += 1
            if response:
                response_body = response.json()
                for each in response_body.get("results", []):
                    self.list_all_sites.append(each)
                    response2 = requests.get(self._url + "/global-manager/api/v1/global-infra/sites/" + each.get("id", "None") + "/enforcement-points", headers=self.headers, cookies=self.cookie, verify=False)
                    GmNsxDomain.api_counter += 1
                    if response2:
                        enforce_paths = [ep.get("path", "None") for ep in response2.json().get("results", [])]
                        self.dict_sitesid_enforcement_points.update({
                            each.get("id", "None") : enforce_paths
                        })
                cursor_value = response_body.get("cursor", "")
                if not cursor_value:
                    break
            else: 
                dict_skipped_settings = {
                    "Object" : ["Federation Sites API"],
                    "Name" : ["Federation Sites"],
                    "ID" : ["/global-manager/api/v1/global-infra/sites"],
                    "Setting" : ["Enumarate API response"],
                    "Json_body" : [json.dumps(response.json(), indent=4)]
                }        
                df_skipped_settings = pandas.DataFrame(dict_skipped_settings)
                df_skipped_settings.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
                print('\n' + '\033[33m' + f"WARNING: API call to '/global-manager/api/v1/global-infra/sites' returned {response.status_code}" + '\033[0m' + "\n")
                break
        self.list_all_enforcement_points_path = [each_ep for each_ep_list in self.dict_sitesid_enforcement_points.values() for each_ep in each_ep_list] #Flatten list of enforcement points

    def get_global_domains(self):
        '''Class method to retrieve all regions (domains) in the default space'''
        # Domains are regions added by the Global manager under Inventory. It's an API location where objects are stored
        self.list_all_domains = []
        self.dict_domain_id_name = {}
        self.dict_domainsid_enforcement_points = {}
        cursor_value = ""
        while True:
            response = requests.get(self._url + "/global-manager/api/v1/global-infra/domains", headers=self.headers, params={"cursor" : cursor_value}, cookies=self.cookie, verify=False)            
            GmNsxDomain.api_counter += 1
            if response:
                response_body = response.json()
                for each in response_body.get("results", []):
                    self.list_all_domains.append(each)
                    self.dict_domain_id_name.update(
                        {
                            each.get("id", "None") : each.get("display_name", "None")
                        }
                    )
                    if each.get("id", "") == "default":
                        self.dict_domainsid_enforcement_points.update({
                            each.get("id", "None") : self.list_all_enforcement_points_path
                        })
                    else:
                        response2 = requests.get(self._url + "/global-manager/api/v1/global-infra/domains/" + each.get("id", "None") + "/domain-deployment-maps", headers=self.headers, cookies=self.cookie, verify=False)
                        GmNsxDomain.api_counter += 1
                        if response2:
                            enforcement_paths = [ep.get("enforcement_point_path", "None") for ep in response2.json().get("results", [])]
                            self.dict_domainsid_enforcement_points.update({
                                each.get("id", "None") : enforcement_paths
                            })
                cursor_value = response_body.get("cursor", "")
                if not cursor_value:
                    break
            else: 
                dict_skipped_settings = {
                    "Object" : ["Federation Domains API"],
                    "Name" : ["Federation Domains"],
                    "ID" : ["/global-manager/api/v1/global-infra/domains"],
                    "Setting" : ["Enumarate API response"],
                    "Json_body" : [json.dumps(response.json(), indent=4)]
                }        
                df_skipped_settings = pandas.DataFrame(dict_skipped_settings)
                df_skipped_settings.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
                print('\n' + '\033[33m' + f"WARNING: API call to '/global-manager/api/v1/global-infra/domains' returned {response.status_code}" + '\033[0m' + "\n")
                break

    def export_global_sites(self):
        ''' This method will export the needed site info and writes to csv'''
        dict_csv_headers = {
            "Name" : [],
            "Path" : [],
            "Local NSX Instance" : [],
            "Enforcement Point" : []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_Sites_{self._url[len('https://'):]}.csv", header=True, index=False)

        for each in tqdm(self.list_all_sites, desc="Exporting vDefend Federation Sites....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            response2 = requests.get(self._url + "/global-manager/api/v1/global-infra/sites/" + each.get("id", "None") + "/enforcement-points", headers=self.headers, cookies=self.cookie, verify=False)
            GmNsxDomain.api_counter += 1
            if response2:
                enforce_paths = [ep.get("path", "None") for ep in response2.json().get("results", [])]                
            dict_sites = {
                "Name" : [each.get("display_name", "NONE")],
                "Path" : [each.get("path")],
                "Local NSX Instance" : ["\n".join([each_site.get("fqdn", "NONE") for each_site in each.get("site_connection_info", [{}])])],
                "Enforcement Point" : ["\n".join(enforce_paths)]
            } 
            df_sites = pandas.DataFrame(dict_sites)
            df_sites.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_Sites_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
        print()

    def export_global_domains(self):
        ''' This method will export regions infomation and writes to csv'''
        dict_csv_headers = {
            "Name" : [],
            "Path" : [],
            "Span to Sites" : [],
            "Enforcement Point" : []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_Domains_{self._url[len('https://'):]}.csv", header=True, index=False)

        for each in tqdm(self.list_all_domains, desc="Exporting vDefend Federation Regions....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            if each.get("id", "") == "default":
                    site_span = self.dict_sitesid_enforcement_points.keys()
                    enf_point = self.list_all_enforcement_points_path
            else:
                response2 = requests.get(self._url + "/global-manager/api/v1/global-infra/domains/" + each.get("id", "None") + "/domain-deployment-maps", headers=self.headers, cookies=self.cookie, verify=False)
                GmNsxDomain.api_counter += 1
                if response2:
                    site_span = [ep.get("display_name", "None") for ep in response2.json().get("results", [])]
                    enf_point = [ep.get("enforcement_point_path", "None") for ep in response2.json().get("results", [])]
            dict_domains = {
                "Name" : [each.get("display_name", "NONE")],
                "Path" : [each.get("path")],
                "Span to Sites" : ["\n".join(site_span)],
                "Enforcement Point" : ["\n".join(enf_point)]
            } 
            df_domains = pandas.DataFrame(dict_domains)
            df_domains.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_Domains_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
        print()

    