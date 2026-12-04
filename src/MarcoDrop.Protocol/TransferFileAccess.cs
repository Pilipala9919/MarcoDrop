namespace MarcoDrop.Protocol;

/// <summary>Identity used for opening outgoing files and committing incoming files.
/// Transport, radio control and the protected session log retain their own identity.</summary>
public class TransferFileAccess
{
    public static TransferFileAccess CurrentProcess { get; } = new();
    public virtual T Run<T>(Func<T> action) => action();
    public virtual Task<T> RunAsync<T>(Func<Task<T>> action) => action();
}
