"""Canonical CVE/project → Vulhub docker-compose path reference.

This is a *reference table* for authoring and checking ``vulhub`` modules, not a runtime
mapping: the library's deploy resolution stays driven by each
[`ModuleRecord`][pipeline.modules.base.ModuleRecord]'s own
[`deploy_method.ref`][pipeline.modules.base.DeployMethod]. Use it when adding a vulhub module
(to fill in the correct compose path for a CVE) and to guard that a module's stored ref is a
real Vulhub directory rather than a typo.

[`vulhub_ref`][pipeline.modules.vulhub_catalog.vulhub_ref] resolves a path CVE-first, then falls
back to a project-name fragment — the same priority a module author reasons through by hand.
"""

from __future__ import annotations

from typing import Dict, Optional

# CVE ID → Vulhub docker-compose directory. The authoritative match when a vuln has a CVE.
VULHUB_CVE_MAP: Dict[str, str] = {
    # Apache httpd
    "CVE-2021-41773": "httpd/CVE-2021-41773",
    "CVE-2021-42013": "httpd/CVE-2021-42013",
    "CVE-2017-7679": "httpd/CVE-2017-7679",
    # Log4j
    "CVE-2021-44228": "log4j/CVE-2021-44228",
    "CVE-2021-45046": "log4j/CVE-2021-45046",
    # Spring
    "CVE-2022-22965": "spring/CVE-2022-22965",
    "CVE-2022-22963": "spring/CVE-2022-22963",
    # OpenSSL
    "CVE-2022-0778": "openssl/CVE-2022-0778",
    # WebLogic
    "CVE-2020-14882": "weblogic/CVE-2020-14882",
    "CVE-2019-2725": "weblogic/CVE-2019-2725",
    "CVE-2017-10271": "weblogic/CVE-2017-10271",
    # Struts2
    "CVE-2017-5638": "struts2/CVE-2017-5638",
    "CVE-2018-11776": "struts2/CVE-2018-11776",
    "CVE-2020-17530": "struts2/CVE-2020-17530",
    # Jenkins
    "CVE-2018-1000861": "jenkins/CVE-2018-1000861",
    "CVE-2019-1003000": "jenkins/CVE-2019-1003000",
    # Drupal
    "CVE-2018-7600": "drupal/CVE-2018-7600",
    "CVE-2019-6340": "drupal/CVE-2019-6340",
    # Confluence
    "CVE-2022-26134": "confluence/CVE-2022-26134",
    "CVE-2021-26084": "confluence/CVE-2021-26084",
    # GitLab
    "CVE-2021-22205": "gitlab/CVE-2021-22205",
    # Redis
    "CVE-2022-0543": "redis/CVE-2022-0543",
    # Samba
    "CVE-2017-7494": "samba/CVE-2017-7494",
    # Shiro
    "CVE-2016-4437": "shiro/CVE-2016-4437",
    # Fastjson
    "CVE-2017-18349": "fastjson/CVE-2017-18349",
    # PostgreSQL
    "CVE-2019-9193": "postgres/CVE-2019-9193",
    # MySQL
    "CVE-2012-2122": "mysql/CVE-2012-2122",
    # Apache Tomcat
    "CVE-2017-12615": "tomcat/CVE-2017-12615",
    "CVE-2020-1938": "tomcat/CVE-2020-1938",
    # PHP-FPM
    "CVE-2019-11043": "php/CVE-2019-11043",
    # Nginx
    "CVE-2013-4547": "nginx/CVE-2013-4547",
    # ActiveMQ
    "CVE-2023-46604": "activemq/CVE-2023-46604",
    # Apache Solr
    "CVE-2019-17558": "solr/CVE-2019-17558",
    # Elasticsearch
    "CVE-2014-3120": "elasticsearch/CVE-2014-3120",
}

# Project-name fragment → its most representative Vulhub path. Consulted only when a vuln has no
# CVE, or its CVE is not in VULHUB_CVE_MAP.
VULHUB_PROJECT_MAP: Dict[str, str] = {
    "openssl": "openssl/CVE-2022-0778",
    "log4j": "log4j/CVE-2021-44228",
    "log4shell": "log4j/CVE-2021-44228",
    "apache": "httpd/CVE-2021-41773",
    "httpd": "httpd/CVE-2021-41773",
    "weblogic": "weblogic/CVE-2020-14882",
    "spring": "spring/CVE-2022-22965",
    "struts": "struts2/CVE-2017-5638",
    "jenkins": "jenkins/CVE-2018-1000861",
    "drupal": "drupal/CVE-2018-7600",
    "shiro": "shiro/CVE-2016-4437",
    "fastjson": "fastjson/CVE-2017-18349",
    "confluence": "confluence/CVE-2022-26134",
    "gitlab": "gitlab/CVE-2021-22205",
    "redis": "redis/CVE-2022-0543",
    "postgres": "postgres/CVE-2019-9193",
    "mysql": "mysql/CVE-2012-2122",
    "samba": "samba/CVE-2017-7494",
    "tomcat": "tomcat/CVE-2017-12615",
    "activemq": "activemq/CVE-2023-46604",
}


def vulhub_ref(cve: Optional[str] = None, project: Optional[str] = None) -> Optional[str]:
    """Resolve the canonical Vulhub docker-compose path for a CVE and/or project name.

    Prefers an exact CVE match; otherwise falls back to the first project-name fragment found in
    ``project``. Returns ``None`` when neither yields a known path.
    """
    if cve:
        hit = VULHUB_CVE_MAP.get(cve.upper())
        if hit:
            return hit
    if project:
        lowered = project.lower()
        for fragment, ref in VULHUB_PROJECT_MAP.items():
            if fragment in lowered:
                return ref
    return None
