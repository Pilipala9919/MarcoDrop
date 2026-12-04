using System.Runtime.InteropServices.WindowsRuntime;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;

namespace MarcoDrop.Bluetooth;

internal static class WindowsWakeScan
{
    private const ushort AppleCompanyId = 0x004c;

    internal static async Task<WakeObservation> ListenAsync(CancellationToken token)
    {
        BluetoothAdapter? adapter;
        try
        {
            adapter = await BluetoothAdapter.GetDefaultAsync().AsTask(token).WaitAsync(token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            return new(WakeStatus.Failed, "等待 Windows 获取蓝牙适配器超时，未开始检测。");
        }
        if (adapter is null)
            return new(WakeStatus.NoAdapter, "Windows 没有提供可用的蓝牙适配器。");
        if (!adapter.IsLowEnergySupported)
            return new(WakeStatus.Unsupported, "当前适配器不支持低功耗蓝牙。");

        var watcher = new BluetoothLEAdvertisementWatcher { ScanningMode = BluetoothLEScanningMode.Passive };
        var applePrefix = new byte[] { 0x4c, 0x00 }.AsBuffer();
        watcher.AdvertisementFilter.BytePatterns.Add(new BluetoothLEAdvertisementBytePattern(
            BluetoothLEAdvertisementDataTypes.ManufacturerSpecificData, 0, applePrefix));
        var result = new TaskCompletionSource<WakeObservation>(TaskCreationOptions.RunContinuationsAsynchronously);

        void Received(BluetoothLEAdvertisementWatcher _, BluetoothLEAdvertisementReceivedEventArgs e)
        {
            if (result.Task.IsCompleted || token.IsCancellationRequested) return;
            try
            {
                if (ContainsWakeSignal(e.Advertisement))
                    result.TrySetResult(new(WakeStatus.Detected, "检测到了附近的隔空投送发送广播。"));
            }
            catch (Exception error) when (error is not OutOfMemoryException)
            {
                result.TrySetResult(AirDropWakeListener.Failure(error));
            }
        }

        void Stopped(BluetoothLEAdvertisementWatcher _, BluetoothLEAdvertisementWatcherStoppedEventArgs e) =>
            result.TrySetResult(StoppedReason(e.Error));

        watcher.Received += Received;
        watcher.Stopped += Stopped;
        try
        {
            if (token.IsCancellationRequested)
                return new(WakeStatus.Failed, "初始化蓝牙监听超时，未开始检测。");
            watcher.Start();
            return await result.Task.WaitAsync(token).ConfigureAwait(false);
        }
        finally
        {
            watcher.Received -= Received;
            watcher.Stopped -= Stopped;
            if (watcher.Status == BluetoothLEAdvertisementWatcherStatus.Started)
                watcher.Stop();
        }
    }

    internal static bool ContainsWakeSignal(BluetoothLEAdvertisement advertisement)
    {
        foreach (var section in advertisement.GetManufacturerDataByCompanyId(AppleCompanyId))
        {
            var data = section.Data;
            if (HasWakeHeader(data.Length, data.GetByte))
                return true;
        }
        return false;
    }

    // Traverse only TLV headers. Never read the tag, identity hashes, or other TLV values.
    internal static bool HasWakeHeader(uint length, Func<uint, byte> readByte)
    {
        uint offset = 0;
        while (length - offset >= 2)
        {
            var type = readByte(offset++);
            var size = readByte(offset++);
            if (size > length - offset) return false;
            if (type == 0x05 && size == 18) return true;
            offset += size;
        }
        return false;
    }

    internal static WakeObservation StoppedReason(BluetoothError error) => error switch
    {
        BluetoothError.RadioNotAvailable or BluetoothError.DisabledByUser =>
            new(WakeStatus.RadioOff, $"蓝牙未开启或无线电不可用（{error}）。"),
        BluetoothError.DisabledByPolicy or BluetoothError.ConsentRequired =>
            new(WakeStatus.PermissionDenied, $"Windows 蓝牙策略或权限阻止检测（{error}）。"),
        BluetoothError.NotSupported or BluetoothError.TransportNotSupported =>
            new(WakeStatus.Unsupported, $"当前适配器不支持此检测（{error}）。"),
        BluetoothError.ResourceInUse => new(WakeStatus.Busy, "蓝牙检测资源正被占用。"),
        _ => new(WakeStatus.Failed, $"Windows 提前结束了蓝牙检测（{error}）。")
    };
}
