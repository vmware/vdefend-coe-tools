'''This module creates a authentication session object '''
__version__ = 1.1
__author__ = "Harikrishnan T"

from tabulate import tabulate
import sys, requests, time
from tqdm import tqdm

class NsxLogin:
    api_counter = 0
    def __init__(self, url, headers, body):
        self._url = url
        self.headers = headers
        self._body = body

    def create_session(self):
        '''Class method to create a session based authentication token (X-XSRFToken) and use it for subsequent operations.'''
        try:
            response = requests.post(self._url + "/api/session/create", headers=self.headers, data=self._body, verify=False)
            NsxLogin.api_counter += 1
        except requests.exceptions.RequestException as exception:
            print(tabulate([["NSX Manager API not reachable", exception]], headers=["Error", "Details"], showindex=True, tablefmt="fancy_grid"))
            sys.exit()
        if response:
            print()
            for each_item in tqdm(range(1), desc=f"Authenticating to {self._url}....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
                self.xsrftoken = response.headers["x-xsrf-token"]
                self.cookie = response.cookies 
            print()           
        else:
            print("\n" + '\033[91m' + f"Authentication Failure ({response.status_code})" + '\033[0m' + "\n")
            print(tabulate([[response.json().get("module_name"), response.json().get("error_message")]], headers=["Module Name", "Error"], showindex=True, tablefmt="fancy_grid"))
            print()
            sys.exit()

    def destroy_session(self):
        '''Class method to destroy the API session token and logout'''
        response = requests.post(self._url + "/api/session/destroy", headers=self.headers, cookies=self.cookie, verify=False)
        NsxLogin.api_counter += 1
        if response:
            for each_item in tqdm(range(1), desc=f"Logging out from {self._url}....Please Wait", bar_format='{n_fmt}/{total_fmt} | {l_bar}{bar} {rate_fmt}{postfix}', colour='green'):
                time.sleep(2)
        print()