"""KUBE vendor registry.

The same Key Automation "KUBE" gate module is sold under several brands, each
with its own Firebase backend. Most users only know their brand name (AVO,
Easy, Levada, ...) and not that it is a KUBE device underneath.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Vendor:
    key: str                 # internal flavor id
    name: str                # user-facing brand name
    project_id: str          # Firebase project id
    api_key: str             # Firebase Web API key (public, shipped in the app)
    rtdb_url: str            # Realtime Database URL (ESP command relay)
    cf_command_ack: str      # cloud function: command acknowledgement
    cf_users_public_keys: str
    cf_update_params_wifi: str

    @property
    def auth_domain(self) -> str:
        return f"{self.project_id}.firebaseapp.com"


# NOTE: The `api_key` values below are Firebase *Web API keys*. They are NOT
# secrets: Firebase ships them in every public app build, they only identify
# the project, and access is governed by Firestore Security Rules (+ App Check),
# not by the key. They are reproduced here exactly as extracted from the public
# vendor apps. (GitHub secret scanning flags the Google-key pattern regardless;
# these alerts are safe to dismiss.)
VENDORS: dict[str, Vendor] = {
    "avo": Vendor(
        key="avo", name="AVO",
        project_id="kube-avo-8af76",
        api_key="AIzaSyBxL23ZBOyPEQjm57R0jd9k497PKy0v7QA",
        rtdb_url="https://kube-avo-8af76-default-rtdb.europe-west1.firebasedatabase.app/",
        cf_command_ack="https://commandack-bwyaa2lafq-ew.a.run.app",
        cf_users_public_keys="https://getuserspublickeys-bwyaa2lafq-ew.a.run.app",
        cf_update_params_wifi="https://updateparamswifi-bwyaa2lafq-ew.a.run.app",
    ),
    "easy": Vendor(
        key="easy", name="Easy",
        project_id="kube-easy",
        api_key="AIzaSyCuTwB438roZ0pR94i3qKbZZqDOqhwxszg",
        rtdb_url="https://kube-easy-default-rtdb.europe-west1.firebasedatabase.app/",
        cf_command_ack="https://commandack-66nl7dppiq-ew.a.run.app",
        cf_users_public_keys="https://getuserspublickeys-66nl7dppiq-ew.a.run.app",
        cf_update_params_wifi="https://updateparamswifi-66nl7dppiq-ew.a.run.app",
    ),
    "key": Vendor(
        key="key", name="Key Automation",
        project_id="kube-key",
        api_key="AIzaSyCVTeI0HLRmCoo99vWRzNng4UDwsE_z11g",
        rtdb_url="https://kube-key-default-rtdb.europe-west1.firebasedatabase.app/",
        cf_command_ack="https://commandack-gnsdtkydiq-ew.a.run.app",
        cf_users_public_keys="https://getuserspublickeys-gnsdtkydiq-ew.a.run.app",
        cf_update_params_wifi="https://updateparamswifi-gnsdtkydiq-ew.a.run.app",
    ),
    # Levada ships with an empty RTDB/CF config in the app build we have; its
    # API key is included so login/discovery can still be attempted. Cloud
    # relay may be inactive for this brand.
    "levada": Vendor(
        key="levada", name="Levada",
        project_id="kube-levada",
        api_key="AIzaSyDu1Ww1d_5qAlCoEKXRGI9iuz8CsEyhewQ",
        rtdb_url="",
        cf_command_ack="", cf_users_public_keys="", cf_update_params_wifi="",
    ),
}

DEFAULT_VENDOR = "avo"


def get_vendor(key: str) -> Vendor:
    return VENDORS[key.lower()]
