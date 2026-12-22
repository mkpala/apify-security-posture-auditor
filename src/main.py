"""Apify Store Pay-Per-Event entrypoint for Enterprise Web & TLS Security Posture Auditor."""

from __future__ import annotations

import asyncio

from apify import Actor

from src.auditor import audit_target


async def _run_single(
    raw_url: str,
    semaphore: asyncio.Semaphore,
    timeout: float,
    check_security_txt: bool,
) -> None:
    async with semaphore:
        try:
            result = await asyncio.to_thread(
                audit_target,
                raw_url,
                timeout=timeout,
                check_security_txt=check_security_txt,
            )
        except Exception as exc:
            Actor.log.warning(f"Audit skipped for '{raw_url}': {exc}")
            # Push error record without billing the domain-audit event.
            await Actor.push_data(
                {
                    "inputUrl": raw_url,
                    "error": str(exc),
                    "score": None,
                    "grade": None,
                }
            )
            return

        # Bill only completed, valid domain audits via Apify Pay-Per-Event.
        await Actor.push_data(result, charged_event_name="domain-audit")


async def main() -> None:
    async with Actor:
        actor_input = await Actor.get_input() or {}
        raw_urls = actor_input.get("urls") or []
        max_urls = max(1, min(1000, int(actor_input.get("maxUrls", 100))))
        timeout = max(3.0, min(30.0, float(actor_input.get("timeoutSeconds", 10))))
        max_concurrency = max(1, min(20, int(actor_input.get("maxConcurrency", 5))))
        check_security_txt = bool(actor_input.get("checkSecurityTxt", True))

        targets = [u.strip() for u in raw_urls if isinstance(u, str) and u.strip()][:max_urls]
        if not targets:
            Actor.log.warning("No valid URLs provided in input.")
            return

        Actor.log.info(f"Auditing {len(targets)} target(s) with concurrency={max_concurrency}.")
        semaphore = asyncio.Semaphore(max_concurrency)
        await asyncio.gather(
            *(
                _run_single(url, semaphore, timeout, check_security_txt)
                for url in targets
            )
        )
        Actor.log.info("Security posture audit completed.")


if __name__ == "__main__":
    asyncio.run(main())
