namespace EasyCert.Acme;

public sealed class AcmeException : Exception
{
    public AcmeException()
    {
    }

    public AcmeException(string message)
        : base(message)
    {
    }

    public AcmeException(string message, Exception inner)
        : base(message, inner)
    {
    }

    public AcmeException(string message, AcmeProblem? problem)
        : base(problem is null ? message : $"{message}: {problem}")
    {
        Problem = problem;
    }

    public AcmeProblem? Problem { get; }
}
