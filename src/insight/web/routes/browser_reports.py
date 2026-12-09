"""The only public diagnostic write: bounded, rate-limited CSP audit summaries."""

from __future__ import annotations

import json

from fastapi import FastAPI, Request, Response
from pydantic import ValidationError

from ... import services
from ...csp import CSP_REPORT_BATCH, CSP_REPORT_PATH
from ...ratelimit import CSP_REPORT, CSP_REPORT_GLOBAL
from ...schemas import CspReportingInput, CspReportInput


def _register_browser_report_routes(app: FastAPI) -> None:
    @app.post(CSP_REPORT_PATH, status_code=204)
    async def csp_report(request: Request) -> Response:
        # The boundary limits bytes and addresses before reading this body. No API/session permission is
        # granted, no intelligence is read, and no cookies or sessions are created here.
        content_type = request.headers.get('content-type', '').partition(';')[0].strip().lower()
        if content_type not in ('application/csp-report', 'application/reports+json'):
            return Response('Unsupported report type', status_code=415)
        try:
            payload = json.loads(await request.body())
            if content_type == 'application/csp-report':
                reports = [CspReportInput.model_validate(payload).report]
            else:
                if not isinstance(payload, list) or not 1 <= len(payload) <= CSP_REPORT_BATCH:
                    return Response('Send one to eight reports at a time', status_code=400)
                reports = [CspReportingInput.model_validate(item).body for item in payload]
        except (ValidationError, ValueError, RecursionError):
            # Never echo rejected input: it may contain a page URL, a secret or a source-code sample.
            return Response('Invalid browser report', status_code=400)
        if len(reports) > 1:
            # The boundary charged the first token before reading. Count every additional record against
            # both budgets, so modern browser batching cannot amplify the number of audit writes.
            address = request.client.host if request.client else 'unknown'
            for identity, policy in (('all', CSP_REPORT_GLOBAL), (address, CSP_REPORT)):
                decision = app.state.csp_report_limiter.hit(identity, policy, cost=len(reports) - 1)
                request.state.rate_limit_headers = decision.headers()
                if not decision.allowed:
                    return Response('Too many reports', status_code=429, headers=decision.headers())
        caller = app.state.session_caller(request.session)
        actor = caller.actor if caller is not None else 'public:csp-report'
        with app.state.session_factory.begin() as db:
            services.set_actor(db, actor)
            for report in reports:
                services.record_csp_report(db, report)
        return Response(status_code=204)
