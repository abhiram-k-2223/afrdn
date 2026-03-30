from agents.models import TrafficMode
from agents.transaction_monitoring_agent import TransactionMonitoringAgent
from agents.pattern_detection_agent import PatternDetectionAgent
from agents.risk_assessment_agent import RiskAssessmentAgent
from agents.traffic_generator import SyntheticTrafficGenerator
import warnings

warnings.filterwarnings("ignore")

# Fraud modes produced by the synthetic generator.
# Transactions generated under these modes carry a simulator-confirmed
# ground-truth label (True = fraud) that is independent of Agent 1's output.
_FRAUD_MODES = {TrafficMode.MULE_NETWORK, TrafficMode.ACCOUNT_TAKEOVER}


def collect_batch(
    batch_size: int,
    mode: TrafficMode,
    agent1: TransactionMonitoringAgent,
    agent2: PatternDetectionAgent,
):
    """
    Collect a batch of transactions for one traffic mode.

    Agents are passed in so the caller can reuse a single pair across all
    modes and epochs — avoiding repeated XGBoost pickle.load on every call.
    """
    gen = SyntheticTrafficGenerator(mode=mode, delay_seconds=0.0, max_count=batch_size)
    for msg in gen:
        # Assign ground_truth_label from simulator scenario.
        # MULE_NETWORK / ACCOUNT_TAKEOVER → confirmed fraud.
        # NORMAL → confirmed legitimate.
        msg.ground_truth_label = msg.traffic_mode in _FRAUD_MODES

        msg = agent1.process(msg)
        if msg.fraud_label:
            agent2.buffer.append(msg)
        msg = agent2.process(msg)
        yield msg


def main():
    # Create agents once — TransactionMonitoringAgent loads an XGBoost model
    # from pickle on init, so recreating it per batch is expensive.
    agent1 = TransactionMonitoringAgent()
    agent2 = PatternDetectionAgent(generate_reasoning=False)
    risk_agent = RiskAssessmentAgent(use_rl=True, device="cpu")

    # Stratified training: equal parts normal and fraud scenarios so the
    # policy sees a balanced label distribution rather than only NORMAL.
    # 171 per mode = 512 total per epoch — sufficient for an 11-dim, 4-action
    # contextual bandit and fast enough to run on a CPU-only machine.
    modes = [
        (TrafficMode.NORMAL,           171),  # ~33% — legitimate baseline
        (TrafficMode.MULE_NETWORK,     171),  # ~33% — mule fraud
        (TrafficMode.ACCOUNT_TAKEOVER, 170),  # ~33% — ATO fraud
    ]

    for epoch in range(10):
        batch = []
        for mode, count in modes:
            batch.extend(collect_batch(count, mode, agent1, agent2))

        labeled = sum(1 for m in batch if m.ground_truth_label is not None)
        print(f"Epoch {epoch}: {labeled}/{len(batch)} labeled transitions")
        risk_agent.train_on_messages(batch)
        print(f"Epoch {epoch} done")

    risk_agent.save_policy("risk_ppo_2.pt")


if __name__ == "__main__":
    main()
