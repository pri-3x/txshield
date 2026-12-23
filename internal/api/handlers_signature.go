package api

import (
	"net/http"
	"time"

	"github.com/pri-3x/txshield/internal/analyzer"
	"github.com/pri-3x/txshield/internal/security/signature"
	"github.com/pri-3x/txshield/pkg/models"
	"github.com/pri-3x/txshield/pkg/txerrors"
)

// SignatureAnalyzeRequest is the body of POST /api/v1/signatures/analyze.
type SignatureAnalyzeRequest = models.SignatureRequest

// handleSignature serves POST /api/v1/signatures/analyze: what signing a
// message would authorize. Reports are returned and never stored, because a
// signing request can carry private text and login challenges.
func (s *Server) handleSignature(w http.ResponseWriter, r *http.Request) {
	e := s.engineOr503(w, r)
	if e == nil {
		return
	}
	var req SignatureAnalyzeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, err)
		return
	}
	in, err := models.ParseSignatureRequest(req, s.cfg.Limits.MaxCalldataBytes)
	if err != nil {
		writeError(w, r, err)
		return
	}
	msg, err := signature.Interpret(in)
	if err != nil {
		writeError(w, r, err)
		return
	}
	// The message decides the network: a permit for another chain is checked
	// against that chain's contracts.
	cs, err := e.resolveChain(r.Context(), msg.ChainID, "")
	if err != nil {
		writeError(w, r, err)
		return
	}
	start := time.Now()
	report, err := e.analyzerFor(cs).AnalyzeSignature(r.Context(), analyzer.SignatureRequest{Message: msg, RequestID: RequestIDFrom(r.Context())})
	if err != nil {
		if txerrors.KindOf(err) == txerrors.KindInternal {
			s.log.Error("signature analysis failed", "err", err)
		}
		writeError(w, r, err)
		return
	}
	if cs.warning != "" && msg.Decoded != nil {
		report.Warnings = append([]string{cs.warning}, report.Warnings...)
	}
	s.metrics.SignatureDuration.Observe(time.Since(start).Seconds())
	s.metrics.Signatures.WithLabelValues(string(report.Signature.Kind), string(report.Risk.Category)).Inc()
	writeJSON(w, http.StatusOK, report)
}
