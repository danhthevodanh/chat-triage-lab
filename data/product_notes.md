How the chat app is meant to work:
- Every request except login needs a session token. Logging out must end the session.
- Only members of a group may read its messages and files. Outsiders must be refused.
- Any member may read every message in their own group, by list or by message number.
- Only a group admin may remove other members. Any member may remove themselves (leave).
- A 401, 403 or 404 answer means the app refused the request.

Severity:
- high: someone outside the group, or with no account, can read or change private content.
- medium: the attacker must already be a group member or already hold a user's token.
- low: no user data or permission is affected.
