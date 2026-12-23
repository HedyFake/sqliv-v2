# Reverse Domain Lookup

import sys
import json
import urllib.request as urllib2
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse

from web import useragents


def reverseip(url):
    """return domains from given the same server"""

    # get only domain name
    url = urlparse(url).netloc if urlparse(url).netloc != '' else urlparse(url).path.split("/")[0]

    source = "http://domains.yougetsignal.com/domains.php"
    useragent = useragents.get()
    contenttype = "application/x-www-form-urlencoded; charset=UTF-8"

    # POST method
    opener = urllib2.build_opener(
        urllib2.HTTPHandler(), urllib2.HTTPSHandler())
    data = urlencode([('remoteAddress', url), ('key', '')]).encode()

    request = urllib2.Request(source, data)
    request.add_header("Content-type", contenttype)
    request.add_header("User-Agent", useragent)

    try:
        result = urllib2.urlopen(request).read()

    except HTTPError as e:
        print("[{}] HTTP error".format(e.code), file=sys.stderr)

    except URLError as e:
        print("URL error, {}".format(e.reason), file=sys.stderr)

    except:
        print("HTTP exception", file=sys.stderr)

    obj = json.loads(result)

    # if successful
    if obj["status"] == 'Success':
        domains = []
        for domain in obj["domainArray"]:
            domains.append(domain[0])
        return domains

    print("[ERR] {}".format(obj["message"]), file=sys.stderr)
    return []
