SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_CONF = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}


def normalize_severity(value):
    v = str(value or "").upper()
    if v == "INFORMATIONAL":
        v = "INFO"
    return v if v in _RANK else "MEDIUM"


def normalize_confidence(value):
    v = str(value or "").upper()
    return v if v in _CONF else "MEDIUM"


def rank(severity):
    return _RANK.get(normalize_severity(severity), 2)


def conf_rank(confidence):
    return _CONF.get(normalize_confidence(confidence), 1)