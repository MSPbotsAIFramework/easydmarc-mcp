"""EasyDMARC settings for the shared registrar (generated.py)."""

# Tools registered nowhere: none. Tools that return a secret are registered like the rest (default off, header required).
NEVER_SERVED = frozenset()

# Tools that return a secret or a sign-in / download link in plain text: tool name -> the only response keys let through
# for that tool. Every other tool still drops these keys (DROP_PATTERN), so nothing is carried over from other tools.
SECRET_OUT = {
    "easydmarc_create_webhook": ["secret", "signingSecret"],
    "easydmarc_regenerate_secret": ["secret", "signingSecret"],
    "easydmarc_create_magic_link": ["url"],
    "easydmarc_download_eml": ["downloadUrl", "url"],
    "easydmarc_download_attachment": ["downloadUrl", "url"],
    "easydmarc_download_all_attachments": ["downloadUrl", "url"],
    "easydmarc_get_invoice_pdf_url": ["url", "pdfUrl", "downloadUrl"],
}

# Tools that need a paging hint are covered by the shared renderer; the vendor pages with page/limit.
PAGING_PARAMS = (("limit", "page"), ("size", "page"), ("max", "page"))

ADDITIVE = frozenset((
    "easydmarc_create_domains_batch", "easydmarc_create_domain_group", "easydmarc_add_domains_to_group",
    "easydmarc_create_webhook", "easydmarc_create_organization", "easydmarc_assign_subscription",
    "easydmarc_add_payment_source", "easydmarc_create_workspace", "easydmarc_invite", "easydmarc_create",
))
OVERWRITES = frozenset(("easydmarc_upsert_billing_info",))
NOT_IDEMPOTENT = frozenset(("easydmarc_renew_subscription", "easydmarc_update_subscription_price", "easydmarc_regenerate_secret",
                            "easydmarc_create_magic_link"))

# Tool name -> what it changes or returns, and whether a change can be undone.
EFFECTS = {
    # changes
    "easydmarc_create_domains_batch": "Adds the given domains to an organization. Can be undone by deleting the domains in EasyDMARC.",
    "easydmarc_update_domain_cafbb6": "Overwrites the settings (group, type) of one domain. The old values are not kept; set them again to undo.",
    "easydmarc_create_domain_group": "Creates a domain group. Can be undone by deleting the group.",
    "easydmarc_update_domain_group": "Overwrites a domain group's fields. The old values are not kept; set them again to undo.",
    "easydmarc_delete_domain_group": "Deletes the domain group. Cannot be undone through this API.",
    "easydmarc_add_domains_to_group": "Adds domains to a group. Can be undone by removing them from the group.",
    "easydmarc_delete_domain1": "Removes one domain from a domain group; the domain itself stays. Can be undone by adding it back.",
    "easydmarc_create_webhook": "Creates a webhook that sends events to the given URL. Can be undone by deleting the webhook.",
    "easydmarc_update_webhook": "Overwrites a webhook's URL, events or active state. The old values are not kept.",
    "easydmarc_delete_webhook": "Deletes the webhook; its deliveries stop. Cannot be undone through this API.",
    "easydmarc_regenerate_secret": "Replaces the webhook signing secret; the old secret stops working at once, so the receiver must be updated. Cannot be undone.",
    "easydmarc_create_magic_link": "Creates a one-time sign-in URL that logs a user into an organization. The link works once for a short time; anyone holding it can sign in as that user. It cannot be revoked here.",
    "easydmarc_create_organization": "Creates an organization in the partner tenant. Can be undone by deleting it.",
    "easydmarc_patch_organization": "Changes the fields given for an organization; other fields stay.",
    "easydmarc_delete_organization": "Deletes the organization and its data. Irreversible.",
    "easydmarc_cancel_subscription": "Cancels the subscription immediately. A cancelled subscription cannot be renewed; a new one has to be assigned.",
    "easydmarc_renew_subscription": "Extends the expiration date of an active subscription by one billing period. May be billed. Each call extends again.",
    "easydmarc_update_subscription_auto_renew": "Turns automatic renewal on or off. Can be undone by setting it back.",
    "easydmarc_assign_subscription": "Assigns a subscription (price) to an organization. Payment is handled by the partner. May be billed.",
    "easydmarc_update_subscription_price": "Replaces the subscription: cancels the active one and creates a new one with the given plan and price. The cancelled subscription cannot be reactivated. May be billed.",
    "easydmarc_add_payment_source": "Adds a payment method (card or PayPal) to an organization. Can be undone by removing it.",
    "easydmarc_remove_payment_source": "Removes a payment method from an organization. Cannot be undone; add it again.",
    "easydmarc_upsert_billing_info": "Creates or overwrites the billing address and payment details of an organization. The old values are not kept.",
    "easydmarc_create_workspace": "Creates a workspace under an organization. Can be undone by deleting it.",
    "easydmarc_delete_workspace": "Deletes the workspace and everything under it. Irreversible.",
    "easydmarc_update_workspace": "Renames a workspace. Can be undone by renaming it back.",
    "easydmarc_invite": "Sends invitation e-mails to the given users. An e-mail cannot be recalled.",
    "easydmarc_create": "Creates users directly in an organization with the given roles; they are active at once and no invitation is sent.",
    "easydmarc_post_revoke_organization_access": "Removes users from the organization and ends their access immediately; the user accounts stay. Undo by inviting or creating them again.",
    "easydmarc_patch_change_personal_info": "Changes the first and last name of a user. The old names are not kept.",
    # sensitive reads
    "easydmarc_find_all_webhooks": "Returns webhook definitions of an owner (name, events, active state); target URLs and secrets are withheld.",
    "easydmarc_get_webhook_by_object_id": "Returns one webhook definition; target URL and secret are withheld.",
    "easydmarc_get_webhook_deliveries": "Returns delivery history of a webhook; payloads and target URLs are withheld.",
    "easydmarc_download_eml": "Returns a short-lived signed download link to the raw e-mail of a failure report. The e-mail holds message content and addresses.",
    "easydmarc_download_attachment": "Returns a short-lived signed download link to one attachment of a failure report (may hold personal data).",
    "easydmarc_download_all_attachments": "Returns a short-lived signed download link to a ZIP of all attachments of a failure report (may hold personal data).",
    "easydmarc_list_plans": "Returns plans available to the partner; prices are withheld.",
    "easydmarc_get_current_partner": "Returns the partner account profile; contact and billing details are withheld.",
    "easydmarc_list_subscriptions": "Returns subscriptions of the partner (plan, status, dates); amounts are withheld.",
    "easydmarc_bulk_list_subscriptions": "Reads subscriptions of several organizations (POST is used for the query body only; nothing is changed); amounts are withheld.",
    "easydmarc_list_payment_sources": "Returns payment methods on file (type, status); card and account numbers are withheld.",
    "easydmarc_list_invoices": "Returns invoices (id, status, dates); amounts are withheld.",
    "easydmarc_get_invoice": "Returns one invoice; amounts and billing contact are withheld.",
    "easydmarc_get_invoice_pdf_url": "Returns a signed link to the invoice PDF, which holds billing details.",
    "easydmarc_get_get_billing_info": "Returns the billing profile of an organization (company name, misc fields); address lines, tax and payment details are withheld.",
    "easydmarc_list_organization_users": "Returns users of an organization (ids, roles, display name); e-mail addresses and avatars are withheld.",
    "easydmarc_get_audit_logs": "Returns audit log entries (action, time, IP address, country); the acting user and user e-mail addresses are withheld.",
    "easydmarc_export_audit_logs": "Returns the audit log as CSV text; it holds user e-mail addresses and IP addresses.",
    "easydmarc_list_workspace_members": "Returns workspace members (ids, roles, display name); e-mail addresses and avatars are withheld.",
    "easydmarc_get_user": "Returns one user's profile and permissions; e-mail address, full name and avatar are withheld.",
}

# Reads that the vendor takes as POST (query in the body) are sent with read handling.
READ_POST_KWARGS = {"read_only": True}
