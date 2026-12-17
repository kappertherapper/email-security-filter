"""Compares sender/domain/links with known phishing campaigns. Plain code, no AI.

A "campaign" is one group of attackers sending the same kind of phishing email
from the same domains. If an email uses one of those domains, we already know it is bad.

This list is an EXAMPLE, made for our test emails. In real life it would come from
a threat-intelligence feed (for example PhishTank or OpenPhish) and be updated daily.
"""

# Campaign name -> the domains it was seen sending from or linking to.
KNOWN_CAMPAIGNS = {
    "Fake parcel delivery fee": ["parcel-info.net", "bpost-delivery.tk", "dhl-parcel-service.net"],
    "PayPal account limited": ["paypal-helpdesk.xyz", "evil-login.xyz", "paypal-secure-verify.com"],
    "Netflix payment declined": ["netflix-billing.click", "netflix-support-verify.click"],
}


def find_campaigns(domains: list[str]) -> list[str]:
    """Names of the known campaigns that use any of these domains (subdomains count too)."""
    found = []
    for name, campaign_domains in KNOWN_CAMPAIGNS.items():
        for domain in domains:
            if any(domain == bad or domain.endswith("." + bad) for bad in campaign_domains):
                found.append(name)
                break
    return found
