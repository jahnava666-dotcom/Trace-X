import React, { useState, useRef, useEffect, useCallback } from 'react';
import { EmailInvestigationCase, AssistantMessage } from '../../types/forensics';
import { apiClient } from '../../api/client';
import { Bot, Send, User, Sparkles } from 'lucide-react';

interface AiAssistantPanelProps {
  caseData: EmailInvestigationCase;
}

export const AiAssistantPanel: React.FC<AiAssistantPanelProps> = ({ caseData }) => {
  // Generate initial messages tailored to the specific active case
  const getInitialMessages = (c: EmailInvestigationCase): AssistantMessage[] => {
    if (c.verdict === 'Critical Threat') {
      return [
        {
          id: 'init-1',
          sender: 'investigator',
          text: `Why was ${c.caseId} classified as a Critical Threat?`,
          timestamp: 'Just now'
        },
        {
          id: 'init-2',
          sender: 'ai',
          text: `Investigation ${c.caseId} received a Threat Score of **${c.riskScore}/100** (${c.verdict}).\n\nKey Findings:\n- Authentication: ${c.auth?.dmarc?.label || 'DMARC: FAIL'}\n- Sender: ${c.from}\n- Telemetry: ${c.summary}`,
          timestamp: 'Just now'
        }
      ];
    } else if (c.verdict === 'Likely Safe') {
      return [
        {
          id: 'init-1',
          sender: 'investigator',
          text: `What is the risk evaluation for ${c.caseId}?`,
          timestamp: 'Just now'
        },
        {
          id: 'init-2',
          sender: 'ai',
          text: `Investigation ${c.caseId} evaluated as **Likely Safe (${c.riskScore}/100)**. Sender authentication aligned with SPF, DKIM, and DMARC policies, and no malicious URLs or payloads were detected.`,
          timestamp: 'Just now'
        }
      ];
    }
    return [
      {
        id: 'init-1',
        sender: 'investigator',
        text: `What is the status of investigation ${c.caseId}?`,
        timestamp: 'Just now'
      },
      {
        id: 'init-2',
        sender: 'ai',
        text: `Investigation ${c.caseId} is evaluated as **${c.verdict} (${c.riskScore}/100)**.\n\nSummary: ${c.summary}`,
        timestamp: 'Just now'
      }
    ];
  };

  const [messages, setMessages] = useState<AssistantMessage[]>(() => getInitialMessages(caseData));
  const [inputQuery, setInputQuery] = useState('');
  const [isTyping, setIsTyping] = useState(false);
  const [aiStatus, setAiStatus] = useState<'connecting' | 'connected' | 'fallback' | 'unavailable' | 'offline'>('connecting');
  const chatBottomRef = useRef<HTMLDivElement>(null);

  // Re-initialize thread when active case switches
  useEffect(() => {
    setMessages(getInitialMessages(caseData));
  }, [caseData.caseId]);

  // Check real AI provider status
  const checkStatus = useCallback(async () => {
    try {
      const res = await apiClient.checkAiStatus();
      if (res.status === 'connected') {
        setAiStatus('connected');
      } else if (res.status === 'unconfigured') {
        setAiStatus('fallback');
      } else if (res.status === 'unavailable') {
        setAiStatus('unavailable');
      } else {
        setAiStatus('offline');
      }
    } catch {
      setAiStatus('offline');
    }
  }, []);

  useEffect(() => {
    checkStatus();
  }, [checkStatus]);

  const promptSuggestions = [
    'Explain this risk score',
    'Explain DMARC failure',
    'Explain in simpler words',
    'Is the attachment dangerous?',
    'What should I investigate next?'
  ];

  const handleSendMessage = async (queryText?: string) => {
    const textToSend = (queryText || inputQuery).trim();
    if (!textToSend || isTyping) return;

    const userMsg: AssistantMessage = {
      id: `usr-${Date.now()}`,
      sender: 'investigator',
      text: textToSend,
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    };

    setMessages((prev) => [...prev, userMsg]);
    if (!queryText) setInputQuery('');
    setIsTyping(true);

    try {
      const chatRes = await apiClient.sendChatMessage(textToSend, `panel-${caseData.caseId}`, {
        current_page: 'results',
        case_id: caseData.caseId,
        case_data: caseData
      });

      if (chatRes.mode === 'ai_llm') {
        setAiStatus('connected');
      } else if (chatRes.mode === 'rule_based_expert') {
        if (aiStatus !== 'connected') setAiStatus('fallback');
      }

      const aiMsg: AssistantMessage = {
        id: `ai-${Date.now()}`,
        sender: 'ai',
        text: chatRes.answer || chatRes.response,
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      };
      setMessages((prev) => [...prev, aiMsg]);
    } catch {
      setAiStatus('unavailable');
      const errMsg: AssistantMessage = {
        id: `ai-err-${Date.now()}`,
        sender: 'ai',
        text: 'Error communicating with TRACE-X intelligence service. Please try again.',
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      };
      setMessages((prev) => [...prev, errMsg]);
    } finally {
      setIsTyping(false);
    }
  };

  useEffect(() => {
    chatBottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, isTyping]);

  return (
    <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm space-y-4">
      <div className="flex items-center justify-between border-b border-slate-100 pb-3.5">
        <div className="flex items-center gap-2.5">
          <div className="p-1.5 rounded-lg bg-blue-600 text-white shadow-sm shadow-blue-500/20">
            <Bot className="w-4 h-4" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-base font-bold text-slate-900">TRACE-X Assistant</h2>
              <span className="bg-blue-100 text-blue-800 text-[10px] font-mono font-bold px-2 py-0.5 rounded-full">
                Context: {caseData.caseId}
              </span>
              {aiStatus === 'connected' && (
                <span className="bg-emerald-100 text-emerald-800 text-[10px] font-bold px-2 py-0.5 rounded-full flex items-center gap-1">
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-500 animate-pulse" />
                  AI Connected
                </span>
              )}
              {aiStatus === 'fallback' && (
                <span className="bg-amber-100 text-amber-800 text-[10px] font-bold px-2 py-0.5 rounded-full flex items-center gap-1">
                  <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
                  Local Fallback
                </span>
              )}
              {aiStatus === 'unavailable' && (
                <span className="bg-rose-100 text-rose-800 text-[10px] font-bold px-2 py-0.5 rounded-full flex items-center gap-1">
                  <span className="h-1.5 w-1.5 rounded-full bg-rose-500" />
                  AI Unavailable
                </span>
              )}
              {aiStatus === 'offline' && (
                <span className="bg-slate-100 text-slate-800 text-[10px] font-bold px-2 py-0.5 rounded-full flex items-center gap-1">
                  <span className="h-1.5 w-1.5 rounded-full bg-slate-500" />
                  Offline Mode
                </span>
              )}
            </div>
            <p className="text-xs text-slate-500">
              Forensic copilot trained on email headers, RFC standards, and cyber threat intelligence.
            </p>
          </div>
        </div>
      </div>

      {/* Conversation Thread */}
      <div className="space-y-3.5 max-h-80 overflow-y-auto pr-1 p-2 bg-slate-50/70 rounded-xl border border-slate-100">
        {messages.map((m) => {
          const isAi = m.sender === 'ai';
          return (
            <div
              key={m.id}
              className={`flex items-start gap-2.5 ${isAi ? '' : 'flex-row-reverse'}`}
            >
              {/* Avatar */}
              <div
                className={`w-7 h-7 rounded-full flex items-center justify-center text-xs flex-shrink-0 ${
                  isAi
                    ? 'bg-blue-600 text-white'
                    : 'bg-slate-800 text-white'
                }`}
              >
                {isAi ? <Bot className="w-4 h-4" /> : <User className="w-4 h-4" />}
              </div>

              {/* Bubble */}
              <div
                className={`max-w-[85%] rounded-2xl px-4 py-2.5 text-xs shadow-sm ${
                  isAi
                    ? 'bg-white text-slate-800 border border-slate-200 leading-relaxed'
                    : 'bg-blue-600 text-white leading-relaxed'
                }`}
              >
                <div className="flex items-center justify-between gap-4 mb-1 text-[10px] opacity-70">
                  <span className="font-semibold">{isAi ? 'Forensic AI' : 'Investigator (You)'}</span>
                  <span>{m.timestamp}</span>
                </div>
                <div className="whitespace-pre-line">{m.text}</div>
              </div>
            </div>
          );
        })}

        {isTyping && (
          <div className="flex items-center gap-2 text-xs text-slate-400 italic pl-10">
            <Bot className="w-3.5 h-3.5 animate-bounce text-blue-600" />
            <span>AI Copilot analyzing investigation telemetry...</span>
          </div>
        )}
        <div ref={chatBottomRef} />
      </div>

      {/* Suggested Prompt Chips */}
      <div className="flex flex-wrap items-center gap-2 pt-1">
        <span className="text-[11px] font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1">
          <Sparkles className="w-3 h-3 text-blue-600" /> Quick Inquiries:
        </span>
        {promptSuggestions.map((suggestion, i) => (
          <button
            key={i}
            onClick={() => handleSendMessage(suggestion)}
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-blue-50 hover:text-blue-700 hover:border-blue-200 transition-all shadow-xs"
          >
            {suggestion}
          </button>
        ))}
      </div>

      {/* Input Box */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          handleSendMessage();
        }}
        className="flex items-center gap-2 pt-2"
      >
        <div className="relative flex-1">
          <input
            type="text"
            value={inputQuery}
            onChange={(e) => setInputQuery(e.target.value)}
            placeholder={`Ask about ${caseData.caseId} (e.g. Explain risk score, DMARC status...)`}
            className="w-full rounded-xl border border-slate-200 bg-white px-4 py-2.5 text-xs text-slate-900 placeholder-slate-400 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-100 transition-all"
          />
        </div>
        <button
          type="submit"
          disabled={!inputQuery.trim() || isTyping}
          className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-4 py-2.5 text-xs font-semibold text-white shadow-sm hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed transition-all"
        >
          <Send className="w-3.5 h-3.5" />
          <span className="hidden sm:inline">Send</span>
        </button>
      </form>
    </div>
  );
};
