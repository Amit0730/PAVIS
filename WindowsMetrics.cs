using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Threading;

namespace Pavis
{
    public static class WindowsMetrics
    {
        [StructLayout(LayoutKind.Sequential)]
        public struct MemoryStatus
        {
            public uint Length;
            public uint LoadPercent;
            public ulong TotalPhysical;
            public ulong AvailablePhysical;
            public ulong TotalPageFile;
            public ulong AvailablePageFile;
            public ulong TotalVirtual;
            public ulong AvailableVirtual;
            public ulong AvailableExtendedVirtual;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PowerStatus
        {
            public byte AcLineStatus;
            public byte BatteryFlag;
            public byte BatteryLifePercent;
            public byte SystemStatusFlag;
            public uint BatteryLifeTime;
            public uint BatteryFullLifeTime;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetSystemTimes(out long idle, out long kernel, out long user);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GlobalMemoryStatusEx(ref MemoryStatus status);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetSystemPowerStatus(out PowerStatus status);

        public static double ReadCpuLoad()
        {
            long firstIdle, firstKernel, firstUser, secondIdle, secondKernel, secondUser;
            if (!GetSystemTimes(out firstIdle, out firstKernel, out firstUser))
                throw new Win32Exception();
            Thread.Sleep(750);
            if (!GetSystemTimes(out secondIdle, out secondKernel, out secondUser))
                throw new Win32Exception();

            long total = secondKernel - firstKernel + secondUser - firstUser;
            if (total <= 0)
                throw new InvalidOperationException("Windows did not return a usable CPU sample.");
            double busy = 100.0 * (total - (secondIdle - firstIdle)) / total;
            return Math.Round(Math.Max(0, Math.Min(100, busy)), 1);
        }

        public static MemoryStatus ReadMemory()
        {
            MemoryStatus status = new MemoryStatus();
            status.Length = (uint)Marshal.SizeOf(typeof(MemoryStatus));
            if (!GlobalMemoryStatusEx(ref status))
                throw new Win32Exception();
            return status;
        }

        public static PowerStatus ReadPower()
        {
            PowerStatus status;
            if (!GetSystemPowerStatus(out status))
                throw new Win32Exception();
            return status;
        }
    }
}
