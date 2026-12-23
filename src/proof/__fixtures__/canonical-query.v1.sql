SELECT eventID, eventTime, eventSource, eventName, awsRegion, recipientAccountId, requestID, eventCategory, readOnly, errorCode, userIdentity, resources, requestParameters, responseElements
FROM 0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0
WHERE eventTime >= '2026-10-30 12:00:00' AND eventTime < '2026-10-30 18:00:00'
AND (
userIdentity.arn LIKE 'arn:aws:iam::%:user/wardensec-proof/%'
OR userIdentity.sessionContext.sessionIssuer.arn LIKE 'arn:aws:iam::%:role/wardensec-proof/%'
OR userIdentity.sessionContext.sourceIdentity LIKE 'wdp-abc123def-%'
OR eventCategory = 'Data'
OR (userIdentity.sessionContext.sourceIdentity LIKE 'wd-defend-%'
AND (userIdentity.sessionContext.sessionIssuer.arn LIKE 'arn:aws:iam::%:role/Wardensec-Defend-Act' OR userIdentity.sessionContext.sessionIssuer.arn LIKE 'arn:aws:iam::%:role/Wardensec-Defend-K8s'))
)
ORDER BY eventTime, eventID
