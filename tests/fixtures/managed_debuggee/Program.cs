using System;
using System.Threading;
internal static class Program
{
    private static int Add(int value)
    {
        var nested = new Node { Next = new Node { Next = new Node { Value = 7 } } }; int result = value + 2;
        Console.WriteLine(result + nested.Next.Next.Value - 7);
        return result;
    }
    private static void Main()
    {
        int answer = Add(40);
        Console.WriteLine(answer);
        for (int i = 0; i < 200; ++i)
            Thread.Sleep(100);
    }
    private sealed class Node { public Node? Next; public int Value; }
}
