# BreachWatch

A free, private phone/web app (an installable PWA) for people in India to:

1. **Find breaches.** Add your email addresses and see which breaches each one appeared in: when, how many accounts, what leaked and how risky it is. Data comes from the free [XposedOrNot](https://xposedornot.com) API, with no key needed. You can add anything you find on Have I Been Pwned by hand.
2. **Trace the source.**
   - The *Tagged addresses* tool makes `you+site@gmail.com` addresses, so a future leak proves which company it came from.
   - The *Spam inspector* reads an email's headers on your phone and identifies who sent it, the signing domain and the sending service. It matches the tagged address automatically.
   - The *Password check* uses Pwned Passwords. Your password is never sent; only the first 5 characters of its SHA-1 hash are.
3. **Act.** One tap drafts letters under Indian law (IT Act s.43A, the SPDI Rules 2011, the DPDP Act 2023): deletion requests to the company's Grievance Officer, escalation letters, CERT-In reports and opt-outs. A tracker counts the one-month deadline and offers escalation when a company misses it.

## Privacy and consent
- Everything is stored in your browser's local storage, on your device only. There is no server and no account.
- **The app never sends email unless you allow it.** Each send asks first: *send this one only*, *send and allow for future breaches*, or *cancel*. Automatic sending can be switched off any time in Settings. Even when it's on, the app only sends to company addresses you've confirmed before.
- Without Gmail connected you can still send everything yourself: *Open in Gmail*, *Mail app* or *Copy*.

## Hosting (free)
It's static files, so host it anywhere that serves HTTPS:
- **GitHub Pages:** push this folder to a repository, then Settings → Pages → Deploy from branch.
- Netlify, Cloudflare Pages or Vercel: drag and drop this folder.

On your phone, open the link, then use *Add to Home screen*. Each person who uses it keeps their own data on their own phone.

## Connecting Gmail (optional, free)
You need this only if you want the app to send emails itself. Steps are in Settings → *Connect Gmail*. You create a free Google Cloud OAuth client, leave it in "Testing" mode and add up to 100 people as test users. The app only asks for the `gmail.send` permission, so it can never read your inbox.

## Limits
- The free database may not have every breach that HIBP has. Cross-check on haveibeenpwned.com.
- Re-scans happen when you open the app (once a day at most), not in the background.
- Suggested company addresses (`privacy@…`) are guesses. Check the Grievance Officer's address in each company's privacy policy.
- This app gives information, not legal advice.
