import { defineApp, router } from "apps";
import { mandatePayRequirements } from "./accounts.js";
import {
  agentcardCloseCard,
  agentcardCollectPendingCard,
  agentcardInfo,
  agentcardListCards,
  agentcardTestCharge,
  agentcardTestFund,
  agentcardWallet,
} from "./tools-agentcard.js";
import { agentcardIssueCard } from "./tools-agentcard-issue.js";
import { briefListTopics, briefRead } from "./tools-brief.js";
import {
  crossmintCheckoutCancel,
  crossmintCheckoutPoll,
  crossmintCheckoutSubmitForm,
  crossmintListCards,
} from "./tools-crossmint.js";
import { crossmintCheckoutStart } from "./tools-crossmint-start.js";
import { crossmintCheckoutPay } from "./tools-crossmint-pay.js";
import { mandateInspect, mandateRevokeRoot, mandateVerify } from "./tools-inspect.js";
import {
  mandateGetUiConfig,
  mandateList,
  mandateRecentAudit,
  mandateSetBuyer,
  mandateSimulateAttack,
  mandateStoreProof,
  status,
} from "./tools-mandate.js";

export {
  agentcardCloseCard,
  agentcardCollectPendingCard,
  agentcardInfo,
  agentcardIssueCard,
  agentcardListCards,
  agentcardTestCharge,
  agentcardTestFund,
  agentcardWallet,
  briefListTopics,
  briefRead,
  crossmintCheckoutCancel,
  crossmintCheckoutPay,
  crossmintCheckoutPoll,
  crossmintCheckoutStart,
  crossmintCheckoutSubmitForm,
  crossmintListCards,
  mandateGetUiConfig,
  mandateInspect,
  mandateList,
  mandateRecentAudit,
  mandateRevokeRoot,
  mandateSetBuyer,
  mandateSimulateAttack,
  mandateStoreProof,
  mandateVerify,
  status,
};

const ICON_DATA_URI =
  "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA2NCA2NCIgZmlsbD0ibm9uZSI+CiAgPHJlY3Qgd2lkdGg9IjY0IiBoZWlnaHQ9IjY0IiByeD0iMTQiIGZpbGw9IiMwZDJlMmIiLz4KICA8cmVjdCB4PSIxLjUiIHk9IjEuNSIgd2lkdGg9IjYxIiBoZWlnaHQ9IjYxIiByeD0iMTIuNSIgc3Ryb2tlPSIjZjVmMmVlIiBzdHJva2Utb3BhY2l0eT0iMC4xNiIgc3Ryb2tlLXdpZHRoPSIxIi8+CiAgPHBhdGggZD0iTTMyIDExTDQ5IDE3LjVWMzEuNUM0OSA0Mi4zIDQxLjcgNTAuNiAzMiA1NEMyMi4zIDUwLjYgMTUgNDIuMyAxNSAzMS41VjE3LjVMMzIgMTFaIiBmaWxsPSIjMTIzYjM2IiBzdHJva2U9IiNmNWYyZWUiIHN0cm9rZS13aWR0aD0iMiIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCIvPgogIDxwYXRoIGQ9Ik0yNC41IDIySDM5LjVNMjQuNSA0MUgzOS41IiBzdHJva2U9IiM4YmM1NDAiIHN0cm9rZS13aWR0aD0iMS43NSIgc3Ryb2tlLWxpbmVjYXA9InJvdW5kIi8+CiAgPHBhdGggZD0iTTI3LjUgMjUuNVYzNy41TTMyIDI1LjVWMzcuNU0zNi41IDI1LjVWMzcuNSIgc3Ryb2tlPSIjOGJjNTQwIiBzdHJva2Utd2lkdGg9IjEuNzUiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIvPgogIDxjaXJjbGUgY3g9IjQ4LjUiIGN5PSIxNS41IiByPSIzIiBmaWxsPSIjOGJjNTQwIi8+Cjwvc3ZnPgo=";

export default defineApp(
  {
    ...mandatePayRequirements,
    icons: [{ src: ICON_DATA_URI, mimeType: "image/svg+xml" }],
  },
  {
    tools: router({
      status,
      mandate: router({
        getUiConfig: mandateGetUiConfig,
        setBuyer: mandateSetBuyer,
        storeProof: mandateStoreProof,
        list: mandateList,
        inspect: mandateInspect,
        verify: mandateVerify,
        revokeRoot: mandateRevokeRoot,
        recentAudit: mandateRecentAudit,
        simulateAttack: mandateSimulateAttack,
      }),
      brief: router({
        listTopics: briefListTopics,
        read: briefRead,
      }),
      crossmint: router({
        listCards: crossmintListCards,
        checkoutStart: crossmintCheckoutStart,
        checkoutPoll: crossmintCheckoutPoll,
        checkoutSubmitForm: crossmintCheckoutSubmitForm,
        checkoutPay: crossmintCheckoutPay,
        checkoutCancel: crossmintCheckoutCancel,
      }),
      agentcard: router({
        info: agentcardInfo,
        wallet: agentcardWallet,
        listCards: agentcardListCards,
        issueCard: agentcardIssueCard,
        collectPendingCard: agentcardCollectPendingCard,
        closeCard: agentcardCloseCard,
        testFund: agentcardTestFund,
        testCharge: agentcardTestCharge,
      }),
    }),
  },
);
