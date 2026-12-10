using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Framework.Collections
{
    public class CircularBuffer<T> : ICollection<T>, ICollection
    {
        private T[] _buffer;
        private int _head;
        private int _count;

        public CircularBuffer(int capacity)
        {
            if (capacity <= 0)
                throw new ArgumentOutOfRangeException(nameof(capacity));

            _buffer = new T[capacity];
        }

        public int Count => _count;

        public int Capacity => _buffer.Length;

        public bool IsReadOnly => false;

        bool ICollection.IsSynchronized => false;

        object ICollection.SyncRoot => this;

        public void Add(T item)
        {
            _buffer[_head] = item;

            _head++;
            if (_head >= _buffer.Length)
                _head = 0;

            if (_count < _buffer.Length)
                _count++;
        }

        public void Clear()
        {
            Array.Clear(_buffer, 0, _buffer.Length);
            _head = 0;
            _count = 0;
        }

        public bool Contains(T item)
        {
            return IndexOf(item) >= 0;
        }

        public bool Remove(T item)
        {
            throw new NotSupportedException(
                "Removing arbitrary items is not supported by a circular buffer.");
        }

        public void CopyTo(T[] array, int arrayIndex)
        {
            if (array == null)
                throw new ArgumentNullException(nameof(array));

            if (arrayIndex < 0)
                throw new ArgumentOutOfRangeException(nameof(arrayIndex));

            if (array.Length - arrayIndex < _count)
                throw new ArgumentException("Insufficient space in destination array.");

            foreach (T item in this)
                array[arrayIndex++] = item;
        }

        void ICollection.CopyTo(Array array, int index)
        {
            if (array == null)
                throw new ArgumentNullException(nameof(array));

            if (array.Rank != 1)
                throw new ArgumentException("Array must be one-dimensional.");

            if (index < 0)
                throw new ArgumentOutOfRangeException(nameof(index));

            if (array.Length - index < _count)
                throw new ArgumentException("Insufficient space in destination array.");

            foreach (T item in this)
                array.SetValue(item, index++);
        }

        public IEnumerator<T> GetEnumerator()
        {
            int start = (_head - _count + _buffer.Length) % _buffer.Length;

            for (int i = 0; i < _count; i++)
            {
                yield return _buffer[(start + i) % _buffer.Length];
            }
        }

        IEnumerator IEnumerable.GetEnumerator()
        {
            return GetEnumerator();
        }

        private int IndexOf(T item)
        {
            var comparer = EqualityComparer<T>.Default;

            int start = (_head - _count + _buffer.Length) % _buffer.Length;

            for (int i = 0; i < _count; i++)
            {
                int index = (start + i) % _buffer.Length;

                if (comparer.Equals(_buffer[index], item))
                    return i;
            }

            return -1;
        }
    }
}
