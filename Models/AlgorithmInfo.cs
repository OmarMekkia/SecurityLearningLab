namespace SecurityLearningLab.Models
{
    public class AlgorithmInfo
    {
        public string Name { get; set; } = string.Empty;
        public string Description { get; set; } = string.Empty;
        public string Mechanism { get; set; } = string.Empty;
        public string InformationLoss { get; set; } = string.Empty;
        public bool IsDeprecated { get; set; }
        public string DeprecationReason { get; set; } = string.Empty;
        public string Category { get; set; } = string.Empty; // "Encoding", "Encryption", "Hashing"
    }
}
