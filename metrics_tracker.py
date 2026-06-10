# metrics_tracker.py
class PerformanceTracker:
    def __init__(self):
        self.tp = 0  # True Positives
        self.tn = 0  # True Negatives
        self.fp = 0  # False Positives
        self.fn = 0  # False Negatives

    def update_metrics(self, is_actual_threat, is_predicted_threat):
        """Updates the confusion matrix variables based on ground truth vs prediction."""
        if is_actual_threat and is_predicted_threat:
            self.tp += 1
        elif not is_actual_threat and not is_predicted_threat:
            self.tn += 1
        elif not is_actual_threat and is_predicted_threat:
            self.fp += 1
        elif is_actual_threat and not is_predicted_threat:
            self.fn += 1

    def generate_accuracy_report(self):
        """Calculates and returns the structured evaluation metrics."""
        total_predictions = self.tp + self.tn + self.fp + self.fn
        
        accuracy = (self.tp + self.tn) / total_predictions if total_predictions > 0 else 0.0
        precision = self.tp / (self.tp + self.fp) if (self.tp + self.fp) > 0 else 0.0
        recall = self.tp / (self.tp + self.fn) if (self.tp + self.fn) > 0 else 0.0
        fpr = self.fp / (self.fp + self.tn) if (self.fp + self.tn) > 0 else 0.0
        fnr = self.fn / (self.fn + self.tp) if (self.fn + self.tp) > 0 else 0.0

        return {
            "Total_Evaluated": total_predictions,
            "Accuracy": round(accuracy, 4),
            "Precision": round(precision, 4),
            "Recall_Sensitivity": round(recall, 4),
            "False_Positive_Rate": round(fpr, 4),
            "False_Negative_Rate": round(fnr, 4)
        }