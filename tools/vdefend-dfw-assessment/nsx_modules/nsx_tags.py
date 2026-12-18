'''This module has methods related to NSX Tags '''
__version__ = 1.1
__author__ = "Harikrishnan T"

import requests,pandas,json
from tqdm import tqdm

class NsxTag:
    api_counter = 0
    def __init__ (self, url, headers, cookie):
        self._url = url
        self.headers = headers
        self.cookie = cookie

    def get_tags(self):
        '''Class method to list all the Tags in the default space (This will also include global tags that has a span)'''
        self.list_all_tags = []
        cursor_value = ""
        while True:
            response = requests.get(self._url + "/policy/api/v1/infra/tags", headers=self.headers, params={"cursor" : cursor_value}, cookies=self.cookie, verify=False)            
            NsxTag.api_counter += 1
            if response:
                response_body = response.json()
                for each in response_body.get("results", []):
                    self.list_all_tags.append(each)
                cursor_value = response_body.get("cursor", "")
                if not cursor_value:
                    break
            else: 
                dict_skipped_settings = {
                    "Object" : ["NSX Tags API"],
                    "Name" : ["Tags"],
                    "ID" : ["/policy/api/v1/infra/tags"],
                    "Setting" : ["Enumerate API response"],
                    "Json_body" : [json.dumps(response.json(), indent=4)]
                }        
                df_skipped_settings = pandas.DataFrame(dict_skipped_settings)
                df_skipped_settings.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_skipped_objects_{self._url[len('https://'):]}.csv", header=False, mode="a", index=False)
                print('\n' + '\033[33m' + f"WARNING: API call to '/policy/api/v1/infra/tags' returned {response.status_code}" + '\033[0m' + "\n")
                break
    
    def export_tags(self):
        dict_csv_headers = {
            "Scope" : [],
            "Tag" : [],
            "No. of objects associated" : [],
            "Objects" : []
        }
        df_csv_headers = pandas.DataFrame(dict_csv_headers)
        df_csv_headers.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_Tags_{self._url[len('https://'):]}.csv", header=True, index=False)

        for each in tqdm(self.list_all_tags, desc="Exporting vDefend Tags....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
            list_objects_tagged = []
            response = requests.get(self._url + "/policy/api/v1/infra/tags/effective-resources", headers=self.headers, params={"scope":each.get("scope", ""), "tag":each.get("tag", "")}, cookies=self.cookie, verify=False)
            NsxTag.api_counter += 1
            if response:
                for each_obj in response.json().get("results", []):
                    if "/global-infra/" in each_obj.get("path", "NONE"):
                        list_objects_tagged.append(each_obj.get("target_type", "UNKNOWN") + " | " + each_obj.get("target_display_name", "UNKNOWN") + " (Global)")
                    else:
                        list_objects_tagged.append(each_obj.get("target_type", "UNKNOWN") + " | " + each_obj.get("target_display_name", "UNKNOWN"))
            dict_df_scope_tag = {
                "Scope" : [each.get("scope", "")],
                "Tag" : [each.get("tag", "")],
                "No. of objects associated" : [each.get("tagged_objects_count", "0")],
                "Objects" : ["\n".join(list_objects_tagged)]
            }
            df_scope_tag = pandas.DataFrame(dict_df_scope_tag)
            df_scope_tag.to_csv(f"./Artifacts_{self._url[len('https://'):]}/vDefend_Tags_{self._url[len('https://'):]}.csv", header=False, index=False, mode="a")
        print()
